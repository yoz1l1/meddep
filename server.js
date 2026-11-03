'use strict';
// MED Departaments — сервер портала. Без внешних зависимостей. Запуск: node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const ROOT=__dirname,DATA=process.env.DATA_DIR||path.join(ROOT,'data'),PUB=path.join(ROOT,'public');
fs.mkdirSync(DATA,{recursive:true});
const P=JSON.parse(fs.readFileSync(path.join(ROOT,'portal.json'),'utf8'));
const PORT=+(process.env.PORT||3000);
// ---------- хранилище в файлах ----------
const store={},dirty=new Set();let ft=null;
const load=(n,d)=>{try{return JSON.parse(fs.readFileSync(path.join(DATA,n),'utf8'))}catch(e){return d}};
const put=(n)=>{dirty.add(n);if(!ft)ft=setTimeout(flush,150)};
function flush(){clearTimeout(ft);ft=null;for(const n of dirty){const f=path.join(DATA,n),t=f+'.tmp';fs.writeFileSync(t,JSON.stringify(store[n]));fs.renameSync(t,f)}dirty.clear()}
process.on('SIGINT',()=>{flush();process.exit()});process.on('SIGTERM',()=>{flush();process.exit()});
store['accounts.json']=load('accounts.json',[]);store['archives.json']=load('archives.json',[]);store['webhooks.json']=load('webhooks.json',{});store['meta.json']=load('meta.json',{next:1});
// ---------- роли и ключи ----------
const ROLES={};
P.departments.forEach(d=>{ROLES[d.id+'_worker']={id:d.id+'_worker',name:d.worker,dept:d.id,kind:'worker'};if(d.head)ROLES[d.id+'_head']={id:d.id+'_head',name:d.head,dept:d.id,kind:'head'}});
P.admins.forEach(a=>ROLES[a.id]={id:a.id,name:a.name,dept:null,kind:'admin'});
const AL='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*?+=-';
const genKey=n=>Array.from(crypto.randomBytes(n),b=>AL[b%AL.length]).join('');
const K=store['keys.json']=load('keys.json',{secret:crypto.randomBytes(32).toString('hex'),roles:{}});
let fresh=false;for(const id in ROLES)if(!K.roles[id]){K.roles[id]=genKey(36);fresh=true}
if(process.env.CHIEF_KEY){K.roles.chief=process.env.CHIEF_KEY;fresh=true}
if(process.env.CURATOR_KEY){K.roles.curator=process.env.CURATOR_KEY;fresh=true}
if(fresh){put('keys.json');if(!process.env.CHIEF_KEY)console.log('Ключ Главного врача:',K.roles.chief)}
const norm=s=>String(s||'').trim().toLowerCase().replace(/\s+/g,' ');
const rid=()=>crypto.randomBytes(12).toString('hex');
const h256=s=>crypto.createHash('sha256').update(String(s)).digest();
const same=(a,b)=>crypto.timingSafeEqual(h256(a),h256(b));
const B32='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function pcode(nick,role){const d=crypto.createHmac('sha256',K.secret).update('pc|'+norm(nick)+'|'+role).digest();let s='';for(let i=0;i<16;i++)s+=B32[d[i]%32];return s.match(/.{4}/g).join('-')}
const keyOk=(role,nick,key)=>{key=String(key||'').trim();if(!key)return false;return same(key,K.roles[role])||same(key.replace(/[\s-]/g,'').toUpperCase(),pcode(nick,role).replace(/-/g,''))};
// ---------- сессии ----------
const b64=b=>Buffer.from(b).toString('base64url');
const sign=p=>{const d=b64(JSON.stringify(p));return d+'.'+crypto.createHmac('sha256',K.secret).update(d).digest('base64url')};
function verify(t){if(!t||typeof t!=='string')return null;const [d,s]=t.split('.');if(!d||!s)return null;const e=crypto.createHmac('sha256',K.secret).update(d).digest('base64url');if(e.length!==s.length||!crypto.timingSafeEqual(Buffer.from(e),Buffer.from(s)))return null;try{const p=JSON.parse(Buffer.from(d,'base64url').toString());return p.e>Date.now()?p:null}catch(e){return null}}
const hits=new Map();const limited=(req,key,max)=>{const ip=(req.headers['x-forwarded-for']||req.socket.remoteAddress||'').split(',')[0].trim(),k=key+ip,now=Date.now();let h=hits.get(k);if(!h||h.r<now)h={n:0,r:now+300000};h.n++;hits.set(k,h);return h.n>max};
// ---------- помощники ----------
const dept=id=>P.departments.find(d=>d.id===id);
const accounts=()=>store['accounts.json'];
const auth=req=>{const p=verify(req.headers['x-token']);if(!p)return null;const a=accounts().find(x=>x.id===p.a);return a&&!a.blocked?a:null};
const kindOf=a=>ROLES[a.role].kind,isAdmin=a=>kindOf(a)==='admin',canDept=(a,d)=>isAdmin(a)||a.dept===d;
const meOf=a=>{const r=ROLES[a.role];return{nick:a.nick,role:a.role,roleName:r.name,kind:r.kind,dept:a.dept,deptName:a.dept?dept(a.dept).name:null,isChief:a.role==='chief',depts:(isAdmin(a)?P.departments:[dept(a.dept)]).map(d=>({id:d.id,name:d.name}))}};
const send=(res,c,o)=>{res.writeHead(c,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(o))};
const body=req=>new Promise((ok,no)=>{let b='',n=0;req.on('data',c=>{n+=c.length;if(n>4e5){no(new Error('Слишком большой запрос'));req.destroy()}else b+=c});req.on('end',()=>{try{ok(b?JSON.parse(b):{})}catch(e){no(new Error('Неверный запрос'))}});req.on('error',no)});
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.png':'image/png','.svg':'image/svg+xml','.woff2':'font/woff2','.ico':'image/x-icon'};
// ---------- Discord ----------
function embeds(a){const fields=[];for(const v of a.values){const t=String(v.value||'—');const parts=t.match(/[\s\S]{1,1000}/g)||['—'];parts.forEach((p,i)=>fields.push({name:(v.label+(i?' (прод.)':'')).slice(0,250),value:p,inline:false}))}
 const out=[];let cur=null,size=0;const mk=()=>({title:(out.length?'':a.title+' № '+a.id).slice(0,250)||undefined,color:0xe0393e,fields:[]});
 for(const f of fields){const l=f.name.length+f.value.length;if(!cur||cur.fields.length>=24||size+l>5200){cur=mk();out.push(cur);size=0}cur.fields.push(f);size+=l}
 if(!cur){cur=mk();out.push(cur)}
 out[0].description='**Отдел:** '+a.deptName+'\n**Автор:** '+a.author+' ('+a.roleName+')';
 const last=out[out.length-1];last.footer={text:'MED Departaments · № '+a.id};last.timestamp=new Date(a.created).toISOString();return out.slice(0,10)}
async function toDiscord(a){const url=store['webhooks.json'][a.dept];if(!url)throw new Error('Вебхук отдела не настроен');
 const r=await fetch(url+(url.includes('?')?'&':'?')+'wait=true',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'MED Departaments',embeds:embeds(a)}),signal:AbortSignal.timeout(12000)});
 if(!r.ok)throw new Error('Discord ответил: HTTP '+r.status)}
async function deliver(a){try{await toDiscord(a);a.status='sent';a.error='';a.sentAt=Date.now()}catch(e){a.status='failed';a.error=String(e.message||e).slice(0,200)}put('archives.json');return a}
const brief=a=>({id:a.id,dept:a.dept,deptName:a.deptName,title:a.title,author:a.author,roleName:a.roleName,created:a.created,status:a.status,error:a.error});
const okHook=u=>/^https:\/\/[^\s]+\/api\/webhooks\/[^\s]+$/.test(u)&&u.length<300;
// ---------- API ----------
async function api(req,res,u){const p=u.pathname.slice(5),G=req.method==='GET';
 if(G&&p==='config')return send(res,200,{title:P.title,departments:P.departments.map(d=>({id:d.id,name:d.name,worker:d.worker,head:d.head})),admins:P.admins});
 if(G&&p==='me'){const a=auth(req);return a?send(res,200,meOf(a)):send(res,401,{error:'Нужно войти'})}
 if(!G&&(p==='register'||p==='login')){if(limited(req,'auth',20))return send(res,429,{error:'Слишком много попыток. Подождите несколько минут.'});
  const b=await body(req),nick=String(b.nick||'').trim().slice(0,32),key=String(b.key||'');if(nick.length<2||!key)return send(res,400,{error:'Введите никнейм и ключ доступа.'});
  if(p==='register'){const role=b.role;if(!ROLES[role])return send(res,400,{error:'Выберите должность.'});
   if(accounts().some(a=>a.norm===norm(nick)))return send(res,400,{error:'Этот никнейм уже зарегистрирован. Используйте вход.'});
   if(!keyOk(role,nick,key))return send(res,400,{error:'Неверный ключ доступа для выбранной должности.'});
   const a={id:rid(),nick,norm:norm(nick),role,dept:ROLES[role].dept,created:Date.now(),blocked:false};accounts().push(a);put('accounts.json');return send(res,200,{token:sign({a:a.id,e:Date.now()+12*3600000}),me:meOf(a)})}
  const a=accounts().find(x=>x.norm===norm(nick));if(!a||a.blocked||!keyOk(a.role,a.nick,key))return send(res,401,{error:'Неверный никнейм или ключ доступа.'});
  return send(res,200,{token:sign({a:a.id,e:Date.now()+12*3600000}),me:meOf(a)})}
 const me=auth(req);if(!me)return send(res,401,{error:'Нужно войти'});
 if(G&&p==='form'){const d=dept(u.searchParams.get('dept'));if(!d||!canDept(me,d.id))return send(res,403,{error:'Нет доступа к отделу'});return send(res,200,{dept:d.id,deptName:d.name,form:d.form})}
 if(G&&p==='archives'){const d=u.searchParams.get('dept');if(!dept(d)||!canDept(me,d))return send(res,403,{error:'Нет доступа к отделу'});
  let L=store['archives.json'].filter(a=>a.dept===d);if(!isAdmin(me)&&kindOf(me)!=='head')L=L.filter(a=>a.authorId===me.id);return send(res,200,{items:L.slice().reverse().map(a=>({...brief(a),values:a.values}))})}
 if(G&&p==='staff'){const d=u.searchParams.get('dept');if(!dept(d)||!canDept(me,d)||(!isAdmin(me)&&kindOf(me)!=='head'))return send(res,403,{error:'Нет доступа'});return send(res,200,{items:accounts().filter(a=>a.dept===d).map(a=>({nick:a.nick,roleName:ROLES[a.role].name,created:a.created,blocked:a.blocked}))})}
 if(G&&p.startsWith('admin/')){if(!isAdmin(me))return send(res,403,{error:'Только для администрации'});const q=p.slice(6);
  if(q==='accounts')return send(res,200,{items:accounts().map(a=>({id:a.id,nick:a.nick,roleName:ROLES[a.role].name,deptName:a.dept?dept(a.dept).name:'Администрация',created:a.created,blocked:a.blocked}))});
  if(q==='keys'||q==='webhooks'){if(me.role!=='chief')return send(res,403,{error:'Только для Главного врача'});
   if(q==='keys')return send(res,200,{items:Object.values(ROLES).map(r=>({id:r.id,name:r.name,deptName:r.dept?dept(r.dept).name:'Администрация',key:K.roles[r.id]}))});
   return send(res,200,{items:P.departments.map(d=>{const w=store['webhooks.json'][d.id]||'';return{id:d.id,name:d.name,set:!!w,tail:w?w.slice(-6):''}})})}
  return send(res,404,{error:'Не найдено'})}
 if(G)return send(res,404,{error:'Не найдено'});
 const b=await body(req);
 if(p==='archive'){const d=dept(b.dept);if(!d||!canDept(me,d.id))return send(res,403,{error:'Нет доступа к отделу'});const vals=[];
  for(const f of d.form.fields){let v=String((b.values||{})[f.id]||'').trim().slice(0,4000);if(f.required&&!v)return send(res,400,{error:'Заполните поле: '+f.label});if(f.type==='select'&&v&&!f.options.includes(v))return send(res,400,{error:'Неверное значение: '+f.label});vals.push({label:f.label,value:v})}
  const m=store['meta.json'],a={id:m.next++,dept:d.id,deptName:d.name,title:d.form.title,author:me.nick,authorId:me.id,roleName:ROLES[me.role].name,created:Date.now(),values:vals,status:'pending',error:''};put('meta.json');store['archives.json'].push(a);await deliver(a);return send(res,200,brief(a))}
 if(p==='archive-retry'){const a=store['archives.json'].find(x=>x.id===b.id);if(!a||!canDept(me,a.dept)||(!isAdmin(me)&&kindOf(me)!=='head'&&a.authorId!==me.id))return send(res,403,{error:'Нет доступа'});await deliver(a);return send(res,200,brief(a))}
 if(p.startsWith('admin/')){if(!isAdmin(me))return send(res,403,{error:'Только для администрации'});const q=p.slice(6);
  if(q==='personal-code'){if(!ROLES[b.role]||String(b.nick||'').trim().length<2)return send(res,400,{error:'Укажите никнейм и должность.'});return send(res,200,{code:pcode(b.nick,b.role)})}
  if(q==='account'){const a=accounts().find(x=>x.id===b.id);if(!a)return send(res,404,{error:'Нет такого аккаунта'});if(a.id===me.id)return send(res,400,{error:'Нельзя изменить свой аккаунт'});
   if(b.action==='delete')store['accounts.json']=accounts().filter(x=>x.id!==a.id);else a.blocked=b.action==='block';put('accounts.json');return send(res,200,{ok:1})}
  if(me.role!=='chief')return send(res,403,{error:'Только для Главного врача'});
  if(q==='webhook'){if(!dept(b.dept))return send(res,400,{error:'Нет такого отдела'});const url=String(b.url||'').trim();if(url&&!okHook(url))return send(res,400,{error:'Это не похоже на ссылку вебхука Discord.'});if(url)store['webhooks.json'][b.dept]=url;else delete store['webhooks.json'][b.dept];put('webhooks.json');return send(res,200,{ok:1})}
  if(q==='webhook-test'){const d=dept(b.dept);if(!d)return send(res,400,{error:'Нет такого отдела'});try{await toDiscord({dept:d.id,deptName:d.name,title:'Проверка связи',id:0,author:me.nick,roleName:ROLES[me.role].name,created:Date.now(),values:[{label:'Сообщение',value:'Тестовое сообщение портала MED Departaments'}]});return send(res,200,{ok:1})}catch(e){return send(res,200,{ok:0,error:String(e.message).slice(0,200)})}}
  if(q==='key-regen'){if(!ROLES[b.role])return send(res,400,{error:'Нет такой должности'});K.roles[b.role]=genKey(36);put('keys.json');return send(res,200,{key:K.roles[b.role]})}}
 send(res,404,{error:'Не найдено'})}
http.createServer(async(req,res)=>{const u=new URL(req.url,'http://x');
 try{if(u.pathname.startsWith('/api/'))return await api(req,res,u);
  let f=path.normalize(path.join(PUB,u.pathname==='/'?'index.html':u.pathname));if(!f.startsWith(PUB)||!fs.existsSync(f)||fs.statSync(f).isDirectory())f=path.join(PUB,'index.html');
  res.writeHead(200,{'Content-Type':MIME[path.extname(f)]||'application/octet-stream'});fs.createReadStream(f).pipe(res)}
 catch(e){send(res,400,{error:e.message||'Ошибка'})}}).listen(PORT,()=>console.log('MED Departaments: http://localhost:'+PORT));
