const json=(statusCode,value)=>({statusCode,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'},body:JSON.stringify(value)});
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const roles=['admin','recorder','followup','manager','employee','viewer'];
export async function handler(event){
 if(event.httpMethod!=='POST')return json(405,{error:'طريقة غير مسموحة'});
 const {SUPABASE_URL:urlRaw,SUPABASE_SERVICE_ROLE_KEY:key,SUPABASE_PUBLIC_KEY:publicKey}=process.env;
 const url=urlRaw?.replace(/\/+$/,'');
 if(!/^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(url||'')||!key)return json(503,{error:'إنشاء الحسابات غير مهيأ. راجع إعدادات Netlify.'});
 const auth=event.headers?.authorization||event.headers?.Authorization;
 if(!auth?.startsWith('Bearer '))return json(401,{error:'يلزم تسجيل الدخول'});
 const adminHeaders={apikey:key,Authorization:'Bearer '+key,'Content-Type':'application/json'};
 try{
  const ur=await fetch(url+'/auth/v1/user',{headers:{apikey:publicKey||key,Authorization:auth}});
  if(!ur.ok)return json(401,{error:'جلسة غير صالحة'});
  const u=await ur.json();if(!uuid.test(u.id||''))return json(401,{error:'جلسة غير صالحة'});
  const pr=await fetch(url+'/rest/v1/profiles?select=role,active,auth_user_id&id=eq.'+u.id,{headers:adminHeaders});
  if(!pr.ok)return json(503,{error:'تعذر التحقق من الصلاحيات؛ تأكد من تنفيذ تحديث قاعدة البيانات'});
  const [p]=await pr.json();if(!p?.active||p.role!=='admin'||p.auth_user_id!==u.id)return json(403,{error:'إنشاء الحسابات متاح لمدير النظام فقط'});
  let x;try{x=JSON.parse(event.body||'{}')}catch{return json(400,{error:'الطلب غير صالح'})}
  if(!x||typeof x!=='object')return json(400,{error:'الطلب غير صالح'});
  const name=typeof x.name==='string'?x.name.trim():'',email=typeof x.email==='string'?x.email.trim().toLowerCase():'',password=x.password,role=x.role,department_id=x.department_id||null;
  if(!name||name.length>200||!roles.includes(role)||typeof password!=='string'||password.length<12||password.length>72||new TextEncoder().encode(password).length>72||!/^\S+@\S+\.\S+$/.test(email)||email.length>254||typeof x.active!=='boolean'||(department_id!==null&&!uuid.test(department_id))||(['manager','employee'].includes(role)&&!department_id))return json(400,{error:'تحقق من الاسم والبريد وكلمة المرور (12 حرفًا على الأقل، 72 بايت كحد أقصى) والدور والإدارة'});
  if(department_id){const d=await fetch(url+'/rest/v1/departments?select=id&id=eq.'+department_id,{headers:adminHeaders});if(!d.ok||!(await d.json()).length)return json(400,{error:'الإدارة غير موجودة'});}
  const ar=await fetch(url+'/auth/v1/admin/users',{method:'POST',headers:adminHeaders,body:JSON.stringify({email,password,email_confirm:true})});
  const a=await ar.json().catch(()=>({}));
  if(!ar.ok)return json(ar.status===429?429:400,{error:ar.status===429?'طلبات كثيرة؛ حاول لاحقًا':(['email_exists','user_already_exists'].includes(a.code||a.error_code)||ar.status===409?'البريد مسجل مسبقًا':'تعذر إنشاء حساب الدخول؛ تحقق من البريد وسياسة كلمة المرور')});
  const id=a.id||a.user?.id;if(!uuid.test(id||''))return json(502,{error:'تعذر تأكيد إنشاء الحساب؛ راجع مدير النظام قبل إعادة المحاولة'});
  let inserted=false;
  try{const r=await fetch(url+'/rest/v1/profiles',{method:'POST',headers:{...adminHeaders,Prefer:'return=minimal'},body:JSON.stringify({id,auth_user_id:id,name,role,department_id,active:x.active})});inserted=r.ok;}catch{}
  if(!inserted){
   // Check for a successful insert if the response was lost before rolling back.
   try{const v=await fetch(url+'/rest/v1/profiles?select=id&id=eq.'+id,{headers:adminHeaders});if(v.ok&&(await v.json()).length)return json(200,{id});if(!v.ok)return json(502,{error:'تعذر التحقق من الحساب؛ راجع مدير النظام قبل إعادة المحاولة'});}catch{return json(502,{error:'تعذر التحقق من الحساب؛ راجع مدير النظام قبل إعادة المحاولة'});}
   let rolled=false;try{rolled=(await fetch(url+'/auth/v1/admin/users/'+id,{method:'DELETE',headers:adminHeaders})).ok}catch{}
   return json(500,{error:rolled?'تعذر حفظ الصلاحيات، وتم التراجع عن إنشاء الحساب. تحقق من تحديث قاعدة البيانات.':'تعذر حفظ الصلاحيات والتراجع عن الحساب؛ يلزم مراجعة مدير النظام'});
  }
  return json(200,{id});
 }catch{return json(500,{error:'تعذر إتمام العملية؛ تحقق من الاتصال وإعدادات الخدمة'})}
}
