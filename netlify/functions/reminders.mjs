// Netlify scheduled function. No public HTTP invocation is supported for scheduled functions in production.
export async function handler(event){
 const {SUPABASE_URL:url,SUPABASE_SERVICE_ROLE_KEY:key,RESEND_API_KEY:mail,REMINDER_FROM:from}=process.env;
 if(!url||!key||!mail||!from)return {statusCode:200,body:'Email reminders not configured'};
 const day=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Gaza',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
 const headers={apikey:key,Authorization:'Bearer '+key,'Content-Type':'application/json'};
 const r=await fetch(url+'/rest/v1/rpc/due_emails',{method:'POST',headers,body:JSON.stringify({day_arg:day})});if(!r.ok)return {statusCode:500,body:'Unable to retrieve reminders'};
 const items=await r.json();let sent=0,failed=0;
 for(const x of items.slice(0,200)){
  try{const m=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+mail,'Content-Type':'application/json','Idempotency-Key':`motabaa/${day}/${x.task_id}/${x.recipient}`},body:JSON.stringify({from,to:[x.email],subject:'منصة متابعة | تذكير بموعد تكليف',text:`لديك تكليف ${x.due_date<day?'متأخر':'قريب الاستحقاق'}. الموعد النهائي: ${x.due_date}. يرجى تسجيل الدخول إلى منصة متابعة للاطلاع على التفاصيل وتحديث حالة التنفيذ.`})});if(!m.ok){failed++;continue}const logged=await fetch(url+'/rest/v1/email_log',{method:'POST',headers:{...headers,Prefer:'resolution=ignore-duplicates,return=minimal'},body:JSON.stringify({task_id:x.task_id,recipient:x.recipient,day})});if(logged.ok)sent++;else failed++}catch{failed++}
 }
 return {statusCode:failed?500:200,body:JSON.stringify({sent,failed,remaining:Math.max(0,items.length-200)})};
}
