import { env as workerEnv } from "cloudflare:workers";
import OAuthProvider, {
	GrantType,
	OAuthError,
	insufficientScope,
	type OAuthResourceAuth,
	type TokenExchangeCallbackOptions,
} from "@cloudflare/workers-oauth-provider";
import { createMcpHandler, getMcpAuthContext } from "agents/mcp/server";
import { MCP_SCOPE, authHandler } from "./auth-handler";
import { listActiveGrants, mcpUserIdFor, revokeAllGrants, whoopUserIdFromMcpUserId } from "./grants";
import { createWhoopMcpServer } from "./mcp-server";
import { vaultFor } from "./token-vault";
import { handleWhoopWebhook, WHOOP_WEBHOOK_PATH } from "./webhooks";
import { createWhoopApi, type WhoopApi } from "./whoop/api";
import { whoopCredentials } from "./whoop/oauth";

export { WhoopTokenVault } from "./token-vault";

// =============================================================================
// whoop-mcp — servidor MCP REMOTO (Streamable HTTP, sin estado) de WHOOP,
// de solo lectura, protegido con OAuth 2.1 (@cloudflare/workers-oauth-provider).
//
//   Cliente MCP ──OAuth 2.1 + PKCE──▶ este Worker ──OAuth 2.0──▶ WHOOP
//
// El Worker es servidor de autorización para los clientes MCP (DCR en
// /register, CIMD, metadata RFC 8414/9728) y cliente OAuth de WHOOP aguas
// arriba. El token de WHOOP vive en un Durable Object por usuario
// (WhoopTokenVault), que lo refresca de forma serializada; el grant del
// cliente MCP solo lleva cifrado el whoopUserId.
//
// Rutas propias además de las del provider:
//   POST /webhooks/whoop     webhooks de WHOOP verificados → reenvío firmado
//   POST /mcp/disconnect     (Bearer) el usuario se desconecta de WHOOP
//   GET  /icon.svg           icono del servidor (serverInfo.icons)
// =============================================================================

const THIRTY_DAYS = 30 * 24 * 60 * 60;
const DISCONNECT_PATH = "/mcp/disconnect";

function currentWhoopUserId(): string {
	const whoopUserId = getMcpAuthContext()?.props?.whoopUserId;
	if (typeof whoopUserId !== "string" || whoopUserId.length === 0) {
		throw new Error("REAUTH: La sesión no identifica ninguna cuenta de WHOOP. Vuelve a conectar WHOOP.");
	}
	return whoopUserId;
}

/** Resuelve el cliente de WHOOP del usuario del token que hace la petición MCP. */
function resolveWhoopApi(): WhoopApi {
	if (!whoopCredentials(workerEnv)) {
		throw new Error(
			"Servidor WHOOP MCP sin configurar: faltan los secretos WHOOP_CLIENT_ID / WHOOP_CLIENT_SECRET del Worker.",
		);
	}
	const vault = vaultFor(workerEnv, currentWhoopUserId());
	return createWhoopApi({ getAccessToken: (rejectedToken) => vault.getAccessToken(rejectedToken) });
}

/**
 * Desconexión completa de un usuario de WHOOP: revoca el acceso de la app en
 * WHOOP (DELETE /v2/user/access), borra su token del vault y revoca TODOS sus
 * grants MCP (todos los clientes: sin acceso en WHOOP ninguno funcionaría).
 */
async function disconnectWhoopUser(
	env: Env,
	whoopUserId: string,
): Promise<{ whoopAccessRevoked: boolean; grantsRevoked: number }> {
	const vaultResult = await vaultFor(env, whoopUserId).disconnect();
	const grantsRevoked = await revokeAllGrants(env, mcpUserIdFor(whoopUserId));
	return { whoopAccessRevoked: vaultResult.whoopAccessRevoked, grantsRevoked };
}

const mcpHandler = createMcpHandler(
	() =>
		createWhoopMcpServer(resolveWhoopApi, () => disconnectWhoopUser(workerEnv, currentWhoopUserId()), {
			publicBaseUrl: workerEnv.PUBLIC_BASE_URL,
		}),
	{ route: "/mcp" },
);

async function handleDisconnectRoute(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
	if (request.method !== "POST") {
		return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "POST" } });
	}
	const whoopUserId = (ctx as ExecutionContext & { props?: { whoopUserId?: unknown } }).props?.whoopUserId;
	if (typeof whoopUserId !== "string" || whoopUserId.length === 0) {
		return Response.json({ error: "invalid_token" }, { status: 401 });
	}
	const result = await disconnectWhoopUser(env, whoopUserId);
	return Response.json(
		{ disconnected: true, whoop_access_revoked: result.whoopAccessRevoked, mcp_grants_revoked: result.grantsRevoked },
		{ headers: { "Cache-Control": "no-store" } },
	);
}

const apiHandler = {
	fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> | Response {
		const auth = (ctx as ExecutionContext & { auth?: OAuthResourceAuth }).auth;
		if (auth && !auth.scope.includes(MCP_SCOPE)) {
			return insufficientScope(auth, [MCP_SCOPE]);
		}
		if (new URL(request.url).pathname === "/mcp/dashboard-data") return dashboardData(request, env, ctx);
		if (new URL(request.url).pathname === DISCONNECT_PATH) return handleDisconnectRoute(request, env, ctx);
		return mcpHandler(request, env, ctx);
	},
} satisfies ExportedHandler<Env>;

interface RevocationTarget {
	userId: string;
	grantId: string;
	whoopUserId: string;
}

/**
 * ¿Es una petición de revocación RFC 7009 (POST /token sin grant_type y con
 * `token`) de un token nuestro? Los tokens del provider son `userId:grantId:secreto`.
 * Solo se lee una copia del cuerpo: el provider procesa la original.
 */
async function revocationTarget(request: Request): Promise<RevocationTarget | null> {
	const contentType = (request.headers.get("Content-Type") ?? "").split(";")[0]!.trim().toLowerCase();
	if (request.method !== "POST" || contentType !== "application/x-www-form-urlencoded") return null;
	let form: FormData;
	try {
		form = await request.clone().formData();
	} catch {
		return null;
	}
	const token = form.get("token");
	if (form.has("grant_type") || typeof token !== "string") return null;
	const parts = token.split(":");
	if (parts.length !== 3) return null;
	const [userId, grantId] = parts as [string, string, string];
	const whoopUserId = whoopUserIdFromMcpUserId(userId);
	return whoopUserId && grantId ? { userId, grantId, whoopUserId } : null;
}

/**
 * Tras una revocación válida: revocar un refresh token borra el grant entero
 * (revocar un access token solo borra ese token y la conexión sigue). Si el
 * grant desapareció y el usuario no tiene otros grants vigentes (otros
 * clientes MCP), se revoca el acceso en WHOOP y se borra su token.
 */
async function afterRevocation(env: Env, target: RevocationTarget): Promise<void> {
	const remaining = await listActiveGrants(env, target.userId);
	if (remaining.some((grant) => grant.id === target.grantId)) return;
	if (remaining.length > 0) {
		console.log(`Grant revocado; el usuario mantiene ${remaining.length} grant(s) de otros clientes: WHOOP sigue conectado.`);
		return;
	}
	const result = await vaultFor(env, target.whoopUserId).disconnect();
	console.log("Último grant revocado: WHOOP desconectado.", { whoopStatus: result.whoopStatus });
}

async function handleTokenEndpoint(
	provider: OAuthProvider<Env>,
	request: Request,
	env: Env,
	ctx: ExecutionContext,
): Promise<Response> {
	const target = await revocationTarget(request);
	if (!target) return provider.fetch(request, env, ctx);
	let existed = false;
	try {
		existed = (await listActiveGrants(env, target.userId)).some((grant) => grant.id === target.grantId);
	} catch (error) {
		console.warn("No se pudo comprobar el grant antes de revocar:", error instanceof Error ? error.message : error);
	}
	const response = await provider.fetch(request, env, ctx);
	// Solo si el grant existía: un token inventado (RFC 7009 responde 200 igual) no desconecta a nadie.
	if (existed && response.ok) {
		ctx.waitUntil(
			afterRevocation(env, target).catch((error) => {
				console.error("Fallo al desconectar WHOOP tras la revocación:", error instanceof Error ? error.message : error);
			}),
		);
	}
	return response;
}

/**
 * En cada refresh del token MCP: si el vault ya no tiene tokens de WHOOP
 * (revocados en WHOOP o refresh token muerto), se responde invalid_grant, lo que
 * revoca este grant y obliga al cliente a re-autorizar en vez de reintentar.
 */
async function tokenExchangeCallback(options: TokenExchangeCallbackOptions<Env>) {
	if (options.grantType !== GrantType.REFRESH_TOKEN) return;
	const whoopUserId = (options.props as { whoopUserId?: unknown } | undefined)?.whoopUserId;
	if (typeof whoopUserId !== "string") {
		throw new OAuthError("invalid_grant", { description: "El grant no identifica ninguna cuenta de WHOOP." });
	}
	let status: string;
	try {
		status = await vaultFor(options.env, whoopUserId).status();
	} catch {
		throw new OAuthError("temporarily_unavailable", {
			description: "No se pudo comprobar la conexión con WHOOP.",
			statusCode: 503,
		});
	}
	if (status !== "connected") {
		throw new OAuthError("invalid_grant", {
			description: "La autorización de WHOOP ya no es válida. Vuelve a conectar WHOOP.",
		});
	}
}

function createProvider(baseUrl: string): OAuthProvider<Env> {
	return new OAuthProvider<Env>({
		apiRoute: "/mcp",
		apiHandler,
		defaultHandler: authHandler as unknown as ExportedHandler<Env>,
		authorizeEndpoint: "/authorize",
		tokenEndpoint: "/token",
		clientRegistrationEndpoint: "/register",
		clientIdMetadataDocumentEnabled: true,
		scopesSupported: [MCP_SCOPE],
		requiredScopes: [MCP_SCOPE],
		resourceMetadata: {
			resource: `${baseUrl}/mcp`,
			authorization_servers: [baseUrl],
			resource_name: "WHOOP (solo lectura)",
		},
		accessTokenTTL: 3600,
		refreshTokenTTL: THIRTY_DAYS,
		// La conexión vive mientras se use (al menos una vez al mes).
		refreshTokenIdleTTL: THIRTY_DAYS,
		tokenExchangeCallback,
	});
}

let cached: { baseUrl: string; provider: OAuthProvider<Env> } | null = null;

function providerFor(env: Env): OAuthProvider<Env> {
	const baseUrl = String(env.PUBLIC_BASE_URL).replace(/\/+$/, "");
	if (!cached || cached.baseUrl !== baseUrl) {
		cached = { baseUrl, provider: createProvider(baseUrl) };
	}
	return cached.provider;
}

export default {
	fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const { pathname } = new URL(request.url);
		if (pathname === WHOOP_WEBHOOK_PATH) return handleWhoopWebhook(request, env, ctx);
		const provider = providerFor(env);
		if (pathname === "/dashboard" || pathname.startsWith("/dashboard/")) return dashboardRoute(provider, request, env, ctx);
		if (pathname === "/token") return handleTokenEndpoint(provider, request, env, ctx);
		return provider.fetch(request, env, ctx);
	},
} satisfies ExportedHandler<Env>;

// Private browser dashboard: reuse the existing OAuth provider, PKCE, and WHOOP vault.
// No WHOOP tokens or health records are exposed before successful authorization.
const DASH_STATE = "__Host-whoop-dashboard-state";
const DASH_SESSION = "__Host-whoop-dashboard-session";
const DASH_MAX_AGE = 30 * 86400;
const dashEnc = new TextEncoder();
const dashDec = new TextDecoder();
const dashB64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
const dashBytes = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const dashRandom = () => dashB64(crypto.getRandomValues(new Uint8Array(32)));
async function dashKey(env: Env) {
  if (!env.WHOOP_CLIENT_SECRET) throw new Error("Dashboard not configured");
  const key = await crypto.subtle.digest("SHA-256", dashEnc.encode("whoop-dashboard-cookie-v1:" + env.WHOOP_CLIENT_SECRET));
  return crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function dashSeal(env: Env, name: string, value: object) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:dashEnc.encode(name)}, await dashKey(env), dashEnc.encode(JSON.stringify(value))));
  return dashB64(new Uint8Array([...iv,...ct]));
}
async function dashOpen<T>(req: Request, env: Env, name: string): Promise<T|null> {
  try {
    const raw = (req.headers.get("Cookie") || "").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="))?.slice(name.length+1);
    if (!raw || raw.length > 6000) return null;
    const bytes = dashBytes(raw);
    const plain = await crypto.subtle.decrypt({name:"AES-GCM",iv:bytes.slice(0,12),additionalData:dashEnc.encode(name)},await dashKey(env),bytes.slice(12));
    const obj = JSON.parse(dashDec.decode(plain)) as T & {exp:number};
    return Number.isFinite(obj.exp) && obj.exp > Date.now() ? obj : null;
  } catch { return null; }
}
function dashCookie(name: string, value: string, age: number) { return name+"="+value+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+age; }
const dashHeaders = {"Cache-Control":"no-store, private", "Referrer-Policy":"no-referrer", "X-Content-Type-Options":"nosniff", "X-Frame-Options":"DENY", "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"};
function dashRedirect(location: string, cookies: string[] = []) { const h = new Headers(dashHeaders); h.set("Location",location); for(const c of cookies) h.append("Set-Cookie",c); return new Response(null,{status:303,headers:h}); }
function dashEsc(s: unknown) { return String(s ?? "—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]!)); }
function dashPage(content: string, status=200, cookie?: string) {
  const headers = new Headers({...dashHeaders,"Content-Type":"text/html; charset=utf-8"}); if(cookie) headers.append("Set-Cookie",cookie);
  return new Response('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Recovery | Personal WHOOP</title><style>*{box-sizing:border-box}body{background:#10141b;color:#f1f5fa;font:16px/1.5 system-ui,sans-serif;max-width:1000px;margin:auto;padding:32px 20px 60px}h1{font-size:38px;letter-spacing:-1.5px;margin:12px 0}h2{margin-top:36px;font-size:23px}p{color:#a6b1bf}a,button{color:#0e151c;background:#72e6ae;border:0;border-radius:10px;padding:11px 18px;display:inline-block;font-weight:650;font-size:15px;text-decoration:none;cursor:pointer}nav{display:flex;gap:10px;align-items:center;flex-wrap:wrap}nav form{margin:0}nav form button{background:#222e3b;color:#f1f5fa}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.metric{background:#18212a;border:1px solid #2c3946;padding:18px;border-radius:14px}.metric span{display:block;color:#a6b1bf;font-size:13px}.metric strong{display:block;font-size:30px;margin:6px 0}.metric small{color:#a6b1bf}.table{overflow:auto;border:1px solid #2c3946;border-radius:12px}table{width:100%;border-collapse:collapse;white-space:nowrap}th,td{padding:10px 14px;text-align:left;border-bottom:1px solid #2c3946}th{color:#a6b1bf;font-size:13px}footer{margin-top:28px;color:#a6b1bf;font-size:12px}</style><body>'+content+'<footer>Personal read-only dashboard · Data retrieved directly from WHOOP · Bahrain time</footer></body></html>',{status,headers});
}
function dashLogin(message="Connect with WHOOP to view your recovery, sleep, strain and workout data.") { return dashPage('<h1>Your recovery</h1><p>'+dashEsc(message)+'</p><a href="/dashboard/login">Connect WHOOP</a>'); }
function dashFmt(n: unknown, unit="", decimals=0) { return typeof n === "number" && Number.isFinite(n) ? n.toFixed(decimals)+unit : "—"; }
function dashTime(n: unknown) { if(typeof n!=="number" || !Number.isFinite(n))return "—";const m=Math.round(n/60000);return Math.floor(m/60)+"h "+String(m%60).padStart(2,"0")+"m"; }
function dashDate(x: unknown, full=false) { if(typeof x!=="string")return "—";const date=new Date(x);return !Number.isFinite(date.getTime())?"—":new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Bahrain",dateStyle:"medium",...(full?{timeStyle:"short" as const}:{})}).format(date); }
// All untrusted API values are escaped before rendering. Missing/unscored values remain blank.
function dashMetric(label:string,val:unknown,caption:unknown="") { return '<div class="metric"><span>'+dashEsc(label)+'</span><strong>'+dashEsc(val)+'</strong><small>'+dashEsc(caption)+'</small></div>'; }
function dashTable(head:string[],rows:unknown[][]) { return '<div class="table"><table><thead><tr>'+head.map(x=>'<th>'+dashEsc(x)+'</th>').join("")+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map(x=>'<td>'+dashEsc(x)+'</td>').join("")+'</tr>').join("")+'</tbody></table></div>'; }
async function dashboardData(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  if(request.method!=="GET") return new Response(null,{status:405,headers:dashHeaders});
  const id=(ctx as ExecutionContext & {props?:{whoopUserId?:unknown}}).props?.whoopUserId;
  if(typeof id!=="string"||!id) return Response.json({error:"Unauthorized"},{status:401,headers:dashHeaders});
  const vault=vaultFor(env,id); const api=createWhoopApi({getAccessToken:rejected=>vault.getAccessToken(rejected)});
  const paths={recovery:"/v2/recovery?limit=7",sleep:"/v2/activity/sleep?limit=10",cycle:"/v2/cycle?limit=7",workout:"/v2/activity/workout?limit=10",body:"/v2/user/measurement/body"};
  const result=Object.fromEntries(await Promise.all(Object.entries(paths).map(async ([k,path])=>{try{return[k,await api.get(path)];}catch{return[k,null];}})));
  return Response.json(result,{headers:dashHeaders});
}
interface DashState {state:string;verifier:string;client:string;exp:number}
interface DashSession {client:string;access:string;refresh:string;accessExp:number;exp:number}
async function dashboardRoute(provider: OAuthProvider<Env>, req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  try {
    const url=new URL(req.url); const base=String(env.PUBLIC_BASE_URL).replace(/\/+$/, "");
    if(url.origin!==base) return dashPage('<h1>Invalid dashboard origin</h1>',400);
    if(!whoopCredentials(env))return dashPage('<h1>Dashboard configuration pending</h1><p>WHOOP authorization is not enabled yet.</p>',503);
    const callback=base+"/dashboard/callback";
    const call=(path:string,init?:RequestInit)=>provider.fetch(new Request(base+path,init),env,ctx);
    const tokenRequest=(form:Record<string,string>)=>call("/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams(form)});
    if(url.pathname==="/dashboard/login" && req.method==="GET") {
      const dcr=await call("/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({client_name:"Personal WHOOP Dashboard",redirect_uris:[callback],token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"],scope:MCP_SCOPE})});
      if(!dcr.ok) return dashPage('<h1>Connection unavailable</h1><p>Registration failed. Please try again later.</p>',502);
      const registration=await dcr.json() as {client_id?:string}; if(!registration.client_id) throw new Error("Registration error");
      const state=dashRandom(),verifier=dashRandom(),challenge=dashB64(new Uint8Array(await crypto.subtle.digest("SHA-256",dashEnc.encode(verifier))));
      const stateBlob=await dashSeal(env,DASH_STATE,{state,verifier,client:registration.client_id,exp:Date.now()+600000});
      const params=new URLSearchParams({response_type:"code",client_id:registration.client_id,redirect_uri:callback,code_challenge:challenge,code_challenge_method:"S256",scope:MCP_SCOPE,state,resource:base+"/mcp"});
      return dashRedirect(base+"/authorize?"+params,[dashCookie(DASH_STATE,stateBlob,600)]);
    }
    if(url.pathname==="/dashboard/callback" && req.method==="GET") {
      const pending=await dashOpen<DashState>(req,env,DASH_STATE); const code=url.searchParams.get("code");
      if(!pending||pending.state!==url.searchParams.get("state")||!code)return dashRedirect(base+"/dashboard",[dashCookie(DASH_STATE,"",0)]);
      const response=await tokenRequest({grant_type:"authorization_code",client_id:pending.client,redirect_uri:callback,code,code_verifier:pending.verifier,resource:base+"/mcp"});
      if(!response.ok)return dashPage('<h1>Authorization could not be completed</h1><p><a href="/dashboard/login">Connect again</a></p>',502);
      const t=await response.json() as {access_token?:string;refresh_token?:string;expires_in?:number};
      if(!t.access_token||!t.refresh_token)throw new Error("Missing OAuth tokens");
      const session={client:pending.client,access:t.access_token,refresh:t.refresh_token,accessExp:Date.now()+(t.expires_in??3600)*1000,exp:Date.now()+DASH_MAX_AGE*1000};
      return dashRedirect(base+"/dashboard",[dashCookie(DASH_STATE,"",0),dashCookie(DASH_SESSION,await dashSeal(env,DASH_SESSION,session),DASH_MAX_AGE)]);
    }
    if(url.pathname==="/dashboard/logout" && req.method==="POST") {
      if(req.headers.get("Origin")!==base)return dashPage('<h1>Invalid request</h1>',403);
      return dashRedirect(base+"/dashboard",[dashCookie(DASH_SESSION,"",0),dashCookie(DASH_STATE,"",0)]);
    }
    if(url.pathname!=="/dashboard" || req.method!=="GET")return new Response(null,{status:404,headers:dashHeaders});
    let session=await dashOpen<DashSession>(req,env,DASH_SESSION); if(!session)return dashLogin();
    let nextCookie: string|undefined;
    if(session.accessExp<Date.now()+60000) {
      const r=await tokenRequest({grant_type:"refresh_token",client_id:session.client,refresh_token:session.refresh,resource:base+"/mcp"});
      if(!r.ok)return dashLogin("Your session expired. Reconnect with WHOOP to continue.");
      const t=await r.json() as {access_token?:string;refresh_token?:string;expires_in?:number}; if(!t.access_token||!t.refresh_token)return dashLogin("Please reconnect with WHOOP.");
      session={...session,access:t.access_token,refresh:t.refresh_token,accessExp:Date.now()+(t.expires_in??3600)*1000,exp:Date.now()+DASH_MAX_AGE*1000};
      nextCookie=dashCookie(DASH_SESSION,await dashSeal(env,DASH_SESSION,session),DASH_MAX_AGE);
    }
    const dataResponse=await call("/mcp/dashboard-data",{headers:{Authorization:"Bearer "+session.access}});
    if(!dataResponse.ok)return dashLogin("Your authorization is no longer available. Connect again.");
    const data=await dataResponse.json() as Record<string,any>;
    const records=(key:string)=>Array.isArray(data[key]?.records)?data[key].records:[];
    const recovery=records("recovery"),sleeps=records("sleep").filter((x:any)=>!x.nap),cycles=records("cycle"),workouts=records("workout");
    const r=recovery[0],sl=sleeps[0],cy=cycles[0],rs=r?.score,ss=sl?.score,cs=cy?.score,st=ss?.stage_summary;
    const totalSleep=st && [st.total_light_sleep_time_milli,st.total_slow_wave_sleep_time_milli,st.total_rem_sleep_time_milli].every((n:unknown)=>typeof n==="number")?st.total_light_sleep_time_milli+st.total_slow_wave_sleep_time_milli+st.total_rem_sleep_time_milli:null;
    let page='<h1>Your recovery</h1><nav><a href="/dashboard">Refresh data</a><form method="post" action="/dashboard/logout"><button>Sign out of dashboard</button></form></nav><p>Updated '+dashEsc(dashDate(new Date().toISOString(),true))+' · Each score uses its latest available WHOOP record.</p>';
    const missing=Object.keys(data).filter(k=>data[k]===null); if(missing.length)page+='<p>Unavailable from WHOOP: '+dashEsc(missing.join(", "))+'.</p>';
    page+='<h2>Recovery</h2><div class="grid">'+dashMetric("Recovery",dashFmt(rs?.recovery_score,"%"),dashDate(r?.created_at))+dashMetric("HRV",dashFmt(rs?.hrv_rmssd_milli," ms",1))+dashMetric("Resting heart rate",dashFmt(rs?.resting_heart_rate," bpm"))+dashMetric("Blood oxygen",dashFmt(rs?.spo2_percentage,"%",1))+dashMetric("Skin temperature",dashFmt(rs?.skin_temp_celsius," °C",1))+'</div>';
    page+='<h2>Sleep</h2><div class="grid">'+dashMetric("Sleep duration",dashTime(totalSleep),dashDate(sl?.end))+dashMetric("Sleep performance",dashFmt(ss?.sleep_performance_percentage,"%"))+dashMetric("Sleep efficiency",dashFmt(ss?.sleep_efficiency_percentage,"%"))+dashMetric("Sleep consistency",dashFmt(ss?.sleep_consistency_percentage,"%"))+dashMetric("Respiratory rate",dashFmt(ss?.respiratory_rate," /min",1))+dashMetric("REM",dashTime(st?.total_rem_sleep_time_milli))+dashMetric("Deep sleep",dashTime(st?.total_slow_wave_sleep_time_milli))+dashMetric("Light sleep",dashTime(st?.total_light_sleep_time_milli))+'</div>';
    page+='<h2>Daily strain</h2><div class="grid">'+dashMetric("Strain",dashFmt(cs?.strain," / 21",1),dashDate(cy?.start))+dashMetric("Average heart rate",dashFmt(cs?.average_heart_rate," bpm"))+dashMetric("Maximum heart rate",dashFmt(cs?.max_heart_rate," bpm"))+dashMetric("Energy",typeof cs?.kilojoule==="number"?dashFmt(cs.kilojoule/4.184," kcal"):"—")+'</div>';
    page+='<h2>Recent recovery</h2>'+dashTable(["Date","Recovery","HRV","Resting HR"],recovery.map((x:any)=>[dashDate(x.created_at),dashFmt(x.score?.recovery_score,"%"),dashFmt(x.score?.hrv_rmssd_milli," ms",1),dashFmt(x.score?.resting_heart_rate," bpm")]))+'<h2>Recent sleep</h2>'+dashTable(["Wake date","Performance","Efficiency","REM","Deep"],sleeps.map((x:any)=>[dashDate(x.end),dashFmt(x.score?.sleep_performance_percentage,"%"),dashFmt(x.score?.sleep_efficiency_percentage,"%"),dashTime(x.score?.stage_summary?.total_rem_sleep_time_milli),dashTime(x.score?.stage_summary?.total_slow_wave_sleep_time_milli)]))+'<h2>Recent workouts</h2>'+dashTable(["Activity","Started","Strain","Average HR","Max HR"],workouts.map((x:any)=>[x.sport_name??("Sport "+(x.sport_id??"—")),dashDate(x.start,true),dashFmt(x.score?.strain,"",1),dashFmt(x.score?.average_heart_rate," bpm"),dashFmt(x.score?.max_heart_rate," bpm")]))+'<h2>Body measurements</h2><div class="grid">'+dashMetric("Height",dashFmt(data.body?.height_meter," m",2))+dashMetric("Weight",dashFmt(data.body?.weight_kilogram," kg",1))+dashMetric("Max heart rate",dashFmt(data.body?.max_heart_rate," bpm"))+'</div>';
    return dashPage(page,200,nextCookie);
  } catch { return dashPage('<h1>Dashboard unavailable</h1><p>Please try again later or reconnect with WHOOP.</p><a href="/dashboard/login">Connect WHOOP</a>',502); }
}
