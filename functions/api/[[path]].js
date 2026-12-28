import { COURSES, findLesson } from "../../lib/courses.js";
const MODEL="@cf/meta/llama-3.1-8b-instruct-fp8-fast";
const COOKIE="__Host-airan_session";
const SESSION_MS=30*86400000;
const GLOBAL_LIMIT=40;
const USER_LIMIT=6;
const enc=new TextEncoder();
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff",...headers}});
const cookie=(req,name)=>{const v=(req.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));return v?v.slice(name.length+1):""};
const random=n=>{const a=new Uint8Array(n);crypto.getRandomValues(a);return a};
const b64=a=>{let s="";for(const x of a)s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")};
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
async function sha(v){return [...new Uint8Array(await crypto.subtle.digest("SHA-256",typeof v==="string"?enc.encode(v):v))].map(x=>x.toString(16).padStart(2,"0")).join("")}
async function passHash(p,s){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);return b64(new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2",salt:s,iterations:120000,hash:"SHA-256"},k,256)))}
function equal(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
function setCookie(t){return COOKIE+"="+t+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000"}
function clearCookie(){return COOKIE+"=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"}
const clean=(v,n=2000)=>typeof v==="string"?v.trim().slice(0,n):"";
async function readBody(req){const n=Number(req.headers.get("content-length")||0);if(n>12000)throw Error("TOO_LARGE");const t=await req.text();if(t.length>12000)throw Error("TOO_LARGE");try{return JSON.parse(t||"{}")}catch{throw Error("BAD_JSON")}}
async function rate(db,key,max,window){const now=Date.now();const r=await db.prepare("INSERT INTO rate_limits(bucket,count,reset_at) VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET count=CASE WHEN reset_at<=? THEN 1 ELSE count+1 END,reset_at=CASE WHEN reset_at<=? THEN excluded.reset_at ELSE reset_at END WHERE reset_at<=? OR count<? RETURNING count").bind(key,now+window,now,now,now,max).first();return !!r}
async function getUser(req,db){const t=cookie(req,COOKIE);if(!t)return null;return await db.prepare("SELECT u.id,u.email,u.name FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? LIMIT 1").bind(await sha(t),Date.now()).first()}
async function newSession(db,userId){const t=b64(random(32));await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(await sha(t),userId,Date.now()+SESSION_MS,Date.now()).run();return t}
function publicCourse(c){return {id:c.id,title:c.title,level:c.level,levelKey:c.levelKey,description:c.description,duration:c.duration,modules:c.modules}}
async function handle(req,env){
 if(!env.DB)return json({error:"DB_OFFLINE",message:"Platforma bazası hazır deyil."},503);
 const u=new URL(req.url),path=u.pathname.replace(/^\/api\/?/,"").replace(/\/$/,""),method=req.method.toUpperCase();
 if(method==="OPTIONS")return new Response(null,{status:204,headers:{allow:"GET,POST,OPTIONS"}});
 if(method==="GET"&&path==="health")return json({ok:true,database:true,ai:!!env.AI,model:MODEL});
 if(method==="GET"&&path==="courses")return json({courses:COURSES.map(publicCourse)});
 if(method==="POST"&&req.headers.get("origin")&&req.headers.get("origin")!==u.origin)return json({error:"BAD_ORIGIN",message:"Sorğu qəbul edilmədi."},403);
 if(method==="POST"&&path==="register"){
  let d;try{d=await readBody(req)}catch(e){return json({error:e.message},400)}
  const name=clean(d.name,80),email=clean(d.email,190).toLowerCase(),password=typeof d.password==="string"?d.password:"";
  if(name.length<2||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<10||password.length>128)return json({error:"INVALID_FIELDS",message:"Ad, düzgün e-poçt və ən azı 10 simvolluq parol daxil et."},400);
  const ip=req.headers.get("cf-connecting-ip")||"unknown";if(!await rate(env.DB,"reg:"+await sha(ip),5,3600000))return json({error:"RATE_LIMIT",message:"Çox sayda cəhd oldu. Bir saat sonra yenidən yoxla."},429);
  if(await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first())return json({error:"REGISTER_FAILED",message:"Bu məlumatlarla hesab yaratmaq mümkün olmadı. Daxil olma məlumatlarını yoxla."},400);
  const salt=random(16),hash=await passHash(password,salt),id=crypto.randomUUID(),now=Date.now();
  try{await env.DB.prepare("INSERT INTO users(id,email,name,password_hash,password_salt,created_at) VALUES(?,?,?,?,?,?)").bind(id,email,name,hash,b64(salt),now).run()}catch{return json({error:"REGISTER_FAILED",message:"Hesab yaratmaq mümkün olmadı. E-poçtu yoxla."},409)}
  const token=await newSession(env.DB,id);return json({user:{id,email,name}},201,{"set-cookie":setCookie(token)});
 }
 if(method==="POST"&&path==="login"){
  let d;try{d=await readBody(req)}catch(e){return json({error:e.message},400)}
  const email=clean(d.email,190).toLowerCase(),password=typeof d.password==="string"?d.password:"";if(!email||!password)return json({error:"INVALID_FIELDS",message:"E-poçt və parolu daxil et."},400);
  const ip=req.headers.get("cf-connecting-ip")||"unknown";if(!await rate(env.DB,"login:"+await sha(ip),12,900000))return json({error:"RATE_LIMIT",message:"Çox sayda giriş cəhdi oldu. 15 dəqiqə sonra yoxla."},429);
  const row=await env.DB.prepare("SELECT id,email,name,password_hash,password_salt FROM users WHERE email=?").bind(email).first();if(!row)return json({error:"LOGIN_FAILED",message:"E-poçt və ya parol yanlışdır."},401);
  if(!equal(await passHash(password,unb64(row.password_salt)),row.password_hash))return json({error:"LOGIN_FAILED",message:"E-poçt və ya parol yanlışdır."},401);
  const token=await newSession(env.DB,row.id);return json({user:{id:row.id,email:row.email,name:row.name}},200,{"set-cookie":setCookie(token)});
 }
 if(method==="POST"&&path==="logout"){const t=cookie(req,COOKIE);if(t)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(t)).run();return json({ok:true},200,{"set-cookie":clearCookie()})}
 if(method==="GET"&&path==="me"){
  const user=await getUser(req,env.DB);if(!user)return json({error:"AUTH_REQUIRED",message:"Davam etmək üçün hesabına daxil ol."},401);
  const [e,p,a]=await Promise.all([env.DB.prepare("SELECT course_id,created_at FROM enrollments WHERE user_id=? ORDER BY created_at DESC").bind(user.id).all(),env.DB.prepare("SELECT course_id,lesson_id,completed,quiz_score,updated_at FROM progress WHERE user_id=?").bind(user.id).all(),env.DB.prepare("SELECT course_id,lesson_id,selected_answer,correct,created_at FROM lesson_attempts WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(user.id).all()]);
  return json({user,enrollments:e.results||[],progress:p.results||[],attempts:a.results||[]});
 }
 if(method==="GET"&&path==="history"){
  const user=await getUser(req,env.DB);if(!user)return json({error:"AUTH_REQUIRED",message:"Daxil ol."},401);
  const lesson=clean(u.searchParams.get("lessonId"),24);const r=await env.DB.prepare("SELECT role,content,created_at FROM chat_messages WHERE user_id=? AND lesson_id=? ORDER BY created_at DESC LIMIT 20").bind(user.id,lesson).all();return json({messages:(r.results||[]).reverse()});
 }
 if(method==="POST"&&path==="enroll"){
  const user=await getUser(req,env.DB);if(!user)return json({error:"AUTH_REQUIRED",message:"Daxil ol."},401);
  let d;try{d=await readBody(req)}catch(e){return json({error:e.message},400)}const c=COURSES.find(x=>x.id===d.courseId);if(!c)return json({error:"NOT_FOUND",message:"Proqram tapılmadı."},404);
  await env.DB.prepare("INSERT OR IGNORE INTO enrollments(id,user_id,course_id,created_at) VALUES(?,?,?,?)").bind(crypto.randomUUID(),user.id,c.id,Date.now()).run();return json({ok:true});
 }
 if(method==="POST"&&path==="attempt"){
  const user=await getUser(req,env.DB);if(!user)return json({error:"AUTH_REQUIRED",message:"Daxil ol."},401);
  let d;try{d=await readBody(req)}catch(e){return json({error:e.message},400)}
  const found=findLesson(clean(d.courseId,40),clean(d.lessonId,40)),selected=Number(d.selectedAnswer);
  if(!found||!Number.isInteger(selected)||selected<0||selected>=found.module.quiz.options.length)return json({error:"INVALID_ANSWER",message:"Cavabı və dərsi yoxla."},400);
  if(!await env.DB.prepare("SELECT id FROM enrollments WHERE user_id=? AND course_id=?").bind(user.id,found.course.id).first())return json({error:"NOT_ENROLLED",message:"Əvvəlcə proqrama qoşul."},403);
  const correct=selected===found.module.quiz.answer,now=Date.now();
  await env.DB.prepare("INSERT INTO lesson_attempts(id,user_id,course_id,lesson_id,selected_answer,correct,created_at) VALUES(?,?,?,?,?,?,?)").bind(crypto.randomUUID(),user.id,found.course.id,found.module.id,selected,correct?1:0,now).run();
  if(correct)await env.DB.prepare("INSERT INTO progress(id,user_id,course_id,lesson_id,completed,quiz_score,updated_at) VALUES(?,?,?,?,1,100,?) ON CONFLICT(user_id,course_id,lesson_id) DO UPDATE SET completed=1,quiz_score=MAX(COALESCE(progress.quiz_score,0),100),updated_at=excluded.updated_at").bind(crypto.randomUUID(),user.id,found.course.id,found.module.id,now).run();
  const attempts=await env.DB.prepare("SELECT COUNT(*) AS total,SUM(CASE WHEN correct=0 THEN 1 ELSE 0 END) AS mistakes FROM lesson_attempts WHERE user_id=? AND course_id=? AND lesson_id=?").bind(user.id,found.course.id,found.module.id).first();
  return json({correct,feedback:found.module.quiz.why,completed:correct,attempts:attempts?.total||1,mistakes:attempts?.mistakes||0,correctAnswer:found.module.quiz.options[found.module.quiz.answer],recommendation:correct?(attempts?.mistakes>0?"Bu mövzuda əvvəl səhv etmisən, növbəti dərsə keçməzdən əvvəl izahı bir dəfə də nəzərdən keçir.":"Mövzunu mənimsədin. Növbəti dərsə keçə bilərsən."):"İzahı yenidən oxu, nümunəni araşdır və AI müəllimdən bu anlayışı başqa üsulla izah etməsini ist."});
}
if(method==="POST"&&path==="progress")return json({error:"USE_ATTEMPT",message:"Dərsi tamamlamaq üçün cavabı /attempt endpoint-i ilə yoxla."},410);
if(method==="POST"&&path==="ask"){
  const user=await getUser(req,env.DB);if(!user)return json({error:"AUTH_REQUIRED",message:"Daxil ol."},401);
  let d;try{d=await readBody(req)}catch(e){return json({error:e.message},400)}const courseId=clean(d.courseId,40),lessonId=clean(d.lessonId,24),message=clean(d.message,1400),found=findLesson(courseId,lessonId);
  if(!found||message.length<2)return json({error:"INVALID_MESSAGE",message:"Dərsi və sualını yoxla."},400);
  if(!await env.DB.prepare("SELECT id FROM enrollments WHERE user_id=? AND course_id=?").bind(user.id,courseId).first())return json({error:"NOT_ENROLLED",message:"AI müəllim üçün əvvəlcə proqrama qoşul."},403);
  if(!env.AI)return json({error:"AI_OFFLINE",message:"AI müəllim hazırda əlçatan deyil. Dərs materialları açıqdır."},503);
  if(!await rate(env.DB,"ai-cool:"+user.id,1,12000))return json({error:"SLOW_DOWN",message:"Növbəti sualdan əvvəl 12 saniyə gözlə."},429);
  const day=new Date().toISOString().slice(0,10),used=await env.DB.prepare("SELECT requests FROM user_ai_usage WHERE user_id=? AND day=?").bind(user.id,day).first();
  if((used?.requests||0)>=USER_LIMIT)return json({error:"USER_LIMIT",message:"Bu gün üçün şəxsi AI müəllim limitin tamamlandı. Dərslərə davam edə bilərsən; limit gecə yenilənəcək."},429);
  const reservation=await env.DB.prepare("INSERT INTO daily_ai_usage(day,requests) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET requests=requests+1 WHERE requests<? RETURNING requests").bind(day,GLOBAL_LIMIT).first();
  if(!reservation)return json({error:"GLOBAL_LIMIT",message:"AIRAN AI müəlliminin bu gün üçün ümumi pulsuz cavab imkanı bitib. Dərslər açıq qalır; imkan gecə yenilənəcək."},429);
  await env.DB.prepare("INSERT INTO user_ai_usage(user_id,day,requests) VALUES(?,?,1) ON CONFLICT(user_id,day) DO UPDATE SET requests=requests+1").bind(user.id,day).run();
  const [recent,attempts]=await Promise.all([env.DB.prepare("SELECT role,content FROM chat_messages WHERE user_id=? AND lesson_id=? ORDER BY created_at DESC LIMIT 8").bind(user.id,lessonId).all(),env.DB.prepare("SELECT selected_answer,correct,created_at FROM lesson_attempts WHERE user_id=? AND course_id=? AND lesson_id=? ORDER BY created_at DESC LIMIT 5").bind(user.id,courseId,lessonId).all()]);
  const history=(recent.results||[]).reverse().map(x=>({role:x.role,content:x.content}));
  const learner=attempts.results?.length?" Son yoxlama nəticələri (ən yenisi əvvəl): "+attempts.results.map(x=>(x.correct?"düzgün":"səhv")+", seçilən cavab indeksi "+x.selected_answer).join("; "):" Bu dərs üzrə hələ yoxlama nəticəsi yoxdur.";
  const system="Sən AIRAN akademiyasının fərdi AI müəllimisən. Tələbənin sualına cavab verərkən onun səviyyəsini və son yoxlama nəticələrini nəzərə al. Təkrar səhv etdiyi anlayışı daha sadə dildə, başqa analogiya və addım-addım nümunə ilə izah et; düzgün cavab veribsə mövzunu dərinləşdir. Səhvini mühakimə etmə. Lazım olduqda fərdi əlavə tapşırıq və qısa yoxlama sualı hazırla. Cavabı konkret, anlaşılan və əsasən Azərbaycan dilində ver. Dərsin kontekstindən kənara çıxanda bunu bildir. Fakt və mənbə uydurma. Proqram: "+found.course.title+". Dərs: "+found.module.title+". Xülasə: "+found.module.summary+". Material: "+found.module.body.join(" ")+" Nümunə: "+found.module.example+learner;
  try{
   const out=await env.AI.run(MODEL,{messages:[{role:"system",content:system},...history,{role:"user",content:message}],max_tokens:320,temperature:0.35});
   const answer=clean(out?.response||out?.result?.response||"",4500);if(!answer)throw Error("EMPTY");
   const now=Date.now();await env.DB.batch([env.DB.prepare("INSERT INTO chat_messages(id,user_id,course_id,lesson_id,role,content,created_at) VALUES(?,?,?,?,?,?,?)").bind(crypto.randomUUID(),user.id,courseId,lessonId,"user",message,now),env.DB.prepare("INSERT INTO chat_messages(id,user_id,course_id,lesson_id,role,content,created_at) VALUES(?,?,?,?,?,?,?)").bind(crypto.randomUUID(),user.id,courseId,lessonId,"assistant",answer,now+1)]);
   return json({answer,remainingToday:Math.max(0,USER_LIMIT-(used?.requests||0)-1)});
  }catch(e){await env.DB.prepare("UPDATE daily_ai_usage SET requests=MAX(0,requests-1) WHERE day=?").bind(day).run();await env.DB.prepare("UPDATE user_ai_usage SET requests=MAX(0,requests-1) WHERE user_id=? AND day=?").bind(user.id,day).run();return json({error:"AI_TEMPORARILY_UNAVAILABLE",message:"AI müəllim hazırda cavab verə bilmir. Bir az sonra yenidən yoxla. Dərslər əlçatandır."},503)}
 }
 return json({error:"NOT_FOUND",message:"API endpoint tapılmadı."},404);
}
export async function onRequest({request,env}){try{return await handle(request,env)}catch(e){return json({error:"SERVER_ERROR",message:e.message==="TOO_LARGE"?"Sorğu çox böyükdür.":"Serverdə gözlənilməz xəta baş verdi."},e.message==="TOO_LARGE"?413:500)}}
