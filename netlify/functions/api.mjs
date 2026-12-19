import {getStore} from "@netlify/blobs";
import {createHmac,createHash,timingSafeEqual,randomUUID} from "node:crypto";
// usuario: [hash sha256 de "USUARIO:contraseña", rol]  (ADMIN todo · ANULA anula · VENTAS registra · VISTA solo ve)
const U={
ADMIN:["fb960821f1d784807faaa8c0a8246634bb27c7288b513784a1190202100258d9","ADMIN"],
KARLA:["86fa3ae1024c41accab10feb8be86de52a23036731db7e1c5af8155e00a93e34","ANULA"],
VENTAS2:["d0938b568a04b9c24950ceb3fd98d74a440ac8e2536179d0b149af721cec9abf","VENTAS"],
VENTAS5:["404728f63b77cf4866619c8385e34d4d1e15b41e2e60fc95c5752d435622f271","VENTAS"],
VENTAS10:["b3988796b5bacd258fa32458b956fbc514a65d42c30a9567274d074b4d8f7e31","VENTAS"],
KAROL:["a711f51db2e6177e1b6d887eaa0b344e875a28b297a20822628790aac58bc56c","VENTAS"],
ALMACEN:["76d6f2ba57d4a312ed925205ff69f5111b3703fef3d842873b007d8dc13a155f","VISTA"],
PATRICIA:["242ac447d2852071e03fef6b749e9afe77788e413cc629420a650bea9fa95544","VENTAS"]};
const EMP=["DIFEMAQ","VARADERO","CONSTRUCTOR MIX"],DOCS=["FACTURA","BOLETA","VALE"];
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{"Content-Type":"application/json"}});
const sig=p=>createHmac("sha256",process.env.AUTH_SECRET).update(p).digest("base64url");
const mk=u=>{const p=Buffer.from(JSON.stringify({u,e:Date.now()+43200000})).toString("base64url");return p+"."+sig(p)};
function ck(t){try{const[p,s]=String(t).split("."),a=Buffer.from(s),b=Buffer.from(sig(p));
 if(a.length!==b.length||!timingSafeEqual(a,b))return null;const d=JSON.parse(Buffer.from(p,"base64url"));return d.e>Date.now()&&U[d.u]?d.u:null}catch{return null}}
export default async req=>{
 if(req.method!=="POST")return J({e:"MÉTODO NO PERMITIDO"},405);
 if(!process.env.AUTH_SECRET)return J({e:"FALTA CONFIGURAR AUTH_SECRET EN NETLIFY"},500);
 let b;try{b=await req.json()}catch{return J({e:"SOLICITUD INVÁLIDA"},400)}
 if(b.a==="login"){
  const u=String(b.u||"").trim().toUpperCase(),h=createHash("sha256").update(u+":"+String(b.p||"")).digest("hex");
  if(!U[u]||U[u][0]!==h)return J({e:"USUARIO O CONTRASEÑA INCORRECTOS."},401);
  return J({t:mk(u),u,r:U[u][1]})}
 const u=ck(b.t);if(!u)return J({e:"SESIÓN VENCIDA"},401);
 const role=U[u][1],st=getStore("registros");
 const all=async()=>{const{blobs}=await st.list({prefix:"r/"});return(await Promise.all(blobs.map(x=>st.get(x.key,{type:"json"})))).filter(Boolean)};
 if(b.a==="list"){let d=await all();if(role==="VENTAS")d=d.filter(r=>r.user===u);return J({d})}
 const c=s=>String(s??"").trim(),n=s=>/^\d{1,12}$/.test(s),N=s=>String(parseInt(s,10));
 const check=async(x,id)=>{
  const bad=e=>({err:J({e},400)});
  const r={emp:u==="KAROL"?c(x.emp):(u==="PATRICIA"?"VARADERO":"DIFEMAQ"),doc:c(x.doc),docn:c(x.docn),ord:c(x.ord),ordn:c(x.ordn),abo:c(x.abo),cli:c(x.cli).toUpperCase().slice(0,80),mot:c(x.mot).toUpperCase().slice(0,120),rem:c(x.rem),remn:c(x.remn),mon:c(x.mon)};
  if(!EMP.includes(r.emp))return bad("ELIGE LA EMPRESA.");
  if(r.doc&&!DOCS.includes(r.doc)||r.rem&&!DOCS.includes(r.rem))return bad("DOCUMENTO NO VÁLIDO.");
  const okOrd=r.doc==="VALE"?["ORDEN DE DESPACHO"]:r.doc?["GUIA DE REMISION"]:["GUIA DE REMISION","ORDEN DE DESPACHO"];
  if(r.ord&&!okOrd.includes(r.ord))return bad("ORDEN NO PERMITIDA PARA ESE DOCUMENTO.");
  if(!(r.doc||r.ord||r.abo))return bad("SELECCIONA DOCUMENTO U ORDEN, O ESCRIBE EL ABONO.");
  if(!r.cli||!r.mot)return bad("COMPLETA CLIENTE Y MOTIVO.");
  for(const[k,kn]of[["doc","docn"],["ord","ordn"],["rem","remn"]]){if(r[k]&&!n(r[kn]))return bad("FALTA UN NÚMERO DE COMPROBANTE VÁLIDO.");if(!r[k])r[kn]=""}
  if(r.abo&&!n(r.abo))return bad("ABONO NO VÁLIDO.");
  if(r.mon){if(!/^\d+(\.\d{1,2})?$/.test(r.mon))return bad("MONTO NO VÁLIDO.");r.mon=parseFloat(r.mon).toFixed(2)}
  const dup=[];
  for(const y of await all()){if(y.id===id||y.emp!==r.emp)continue;
   if(r.doc&&y.doc===r.doc&&y.docn&&N(y.docn)===N(r.docn)&&!dup.includes("DOCUMENTO"))dup.push("DOCUMENTO");
   if(r.ord&&y.ord===r.ord&&y.ordn&&N(y.ordn)===N(r.ordn)&&!dup.includes("ORDEN"))dup.push("ORDEN");
   if(r.abo&&y.abo&&N(y.abo)===N(r.abo)&&!dup.includes("ABONO"))dup.push("ABONO")}
  if(dup.length)return{err:J({e:"⚠ "+dup.map(d=>d+" YA HA SIDO REGISTRADO").join(". ")+" EN "+r.emp+".",dup},409)};
  return{r}};
 const key=id=>"r/"+String(id).replace(/[^\w-]/g,"");
 if(b.a==="add"){
  if(role!=="VENTAS"&&role!=="ADMIN")return J({e:"SIN PERMISO PARA REGISTRAR."},403);
  const v=await check(b.r||{});if(v.err)return v.err;
  const r={id:randomUUID(),fecha:new Date().toISOString(),user:u,...v.r};
  await st.setJSON("r/"+r.id,r);return J({ok:1})}
 if(b.a==="edit"){
  if(role!=="VENTAS"&&role!=="ADMIN")return J({e:"SIN PERMISO PARA CORREGIR."},403);
  const old=await st.get(key(b.id),{type:"json"});
  if(!old||old.user!==u)return J({e:"REGISTRO NO ENCONTRADO."},404);
  if(!old.rech||old.an)return J({e:"SOLO SE PUEDEN CORREGIR SOLICITUDES RECHAZADAS."},409);
  const v=await check(b.r||{},old.id);if(v.err)return v.err;
  const r={...old,...v.r,mod:new Date().toISOString()};delete r.rech;
  await st.setJSON(key(b.id),r);return J({ok:1})}
 if(b.a==="anular"||b.a==="revertir"||b.a==="rechazar"){
  if(!(role==="ADMIN"||(role==="ANULA"&&b.a!=="revertir")))return J({e:"SIN PERMISO PARA ESTA ACCIÓN."},403);
  const k=key(b.id),r=await st.get(k,{type:"json"});
  if(!r)return J({e:"REGISTRO NO ENCONTRADO."},404);
  if(b.a==="revertir"){if(!r.an)return J({e:"NO ESTÁ ANULADO."},409);delete r.an}
  else{
   if(r.an)return J({e:"YA ESTÁ ANULADO."},409);
   if(r.rech)return J({e:"LA SOLICITUD ESTÁ RECHAZADA. ESPERA LA CORRECCIÓN."},409);
   if(b.a==="anular")r.an={fecha:new Date().toISOString(),por:u};
   else r.rech={fecha:new Date().toISOString(),por:u,motivo:c(b.m).toUpperCase().slice(0,120)}}
  await st.setJSON(k,r);return J({ok:1})}
 return J({e:"ACCIÓN DESCONOCIDA"},400)};
export const config={path:"/api"};
