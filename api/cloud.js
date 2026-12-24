import {get,put} from '@vercel/blob'
import {createHash} from 'node:crypto'
const validId=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x)
const str=x=>typeof x==='string'
function valid(data){
 return Array.isArray(data)&&data.length&&data.every(b=>str(b.name)&&Array.isArray(b.books)&&b.books.length&&b.books.every(t=>
 str(t.name)&&(!t.currency||Intl.supportedValuesOf('currency').includes(t.currency))&&Array.isArray(t.entries)&&t.entries.every(e=>
 Number.isSafeInteger(e.amount)&&e.amount!==0&&str(e.date)&&/^\d{4}-\d\d-\d\d$/.test(e.date)&&['party','note','category','mode'].every(k=>str(e[k]))&&(!e.receipt||str(e.receipt)&&/^data:(image\/(jpeg|png|webp)|application\/pdf);base64,[A-Za-z0-9+/]+=*$/.test(e.receipt)))))
}
import {randomBytes,scrypt,timingSafeEqual} from 'node:crypto'
import {promisify} from 'node:util'
const derive=promisify(scrypt)
const random=()=>randomBytes(32).toString('hex')
const hash=value=>createHash('sha256').update(value).digest('hex')
const digest=(password,salt)=>derive(password,salt,64,{N:32768,r:8,p:3,maxmem:67108864})
async function read(path){
 const r=await get(path,{access:'private',useCache:false})
 return r?{value:await new Response(r.stream).json(),tag:r.blob.etag}:{}
}
async function write(path,value,tag){
 return put(path,JSON.stringify(value),{access:'private',addRandomSuffix:false,allowOverwrite:!!tag,...(tag?{ifMatch:tag}:{})})
}
async function authenticate(req,res,fail){
 const {action,password,email,recovery,legacy}=req.body
 const now=Date.now()
 const setCookie=(v,age)=>res.setHeader('Set-Cookie','__Host-ledger='+v+'; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age='+age)
 if(!['signup','login','reset'].includes(action)){
 const cookie=req.headers.cookie?.match(/(?:^|; *)__Host-ledger=([a-f0-9]{64})\.([a-f0-9]{64})(?:;|$)/)
 if(!cookie)return fail(401,'Sign in again')
 const path='accounts/'+cookie[1]+'.json'
 const {value:user,tag}=await read(path)
 const token=hash(cookie[2])
 if(!user||!(user.sessions[token]>now))return fail(401,'Session expired. Sign in again.')
 if(action==='logout'){
 delete user.sessions[token];setCookie('',0);await write(path,user,tag);return res.json({ok:true})
 }
 return user.id
 }
 if(!str(email)||email.length>254||!/^\S+@[^@\s]+\.[^@\s]+$/.test(email)||!str(password)||password.length<12||password.length>256)return fail(400,'Use a valid email and a password of 12–256 characters.')
 const uid=hash(email.trim().toLowerCase()),path='accounts/'+uid+'.json'
 const {value:existing,tag}=await read(path)
 let user=existing,code
 if(action==='signup'){
 if(user)return fail(409,'Account unavailable. Try signing in or resetting your password.')
 let id=random().slice(0,32)
 if(legacy){
 if(!str(legacy)||!/^ll_[a-f0-9]{64}$/.test(legacy))return fail(400,'Invalid migration key')
 id=hash(legacy).slice(0,32)
 const claim='claims/'+id+'.json'
 const claimed=await read(claim)
 if(claimed.value&&claimed.value!==uid)return fail(409,'This workspace has already been migrated.')
 if(!claimed.value)await write(claim,uid)
 }
 user={id,sessions:{}}
 }else{
 if(!user)return fail(401,'Incorrect credentials')
 if(user.lock>now)return fail(429,'Too many attempts. Try again in 15 minutes.')
 const ok=action==='reset'?str(recovery)&&hash(recovery.trim())===user.recovery:timingSafeEqual(await digest(password,user.salt),Buffer.from(user.password,'hex'))
 if(!ok){
 user.failed=(user.failed||0)+1
 if(user.failed>=6){user.lock=now+900000;user.failed=0}
 await write(path,user,tag);return fail(401,'Incorrect credentials')
 }
 }
 if(action!=='login'){
 code=random().slice(0,32);user.recovery=hash(code);user.salt=random()
 user.password=(await digest(password,user.salt)).toString('hex')
 user.sessions={}
 }
 user.failed=0;user.lock=0
 const token=random()
 user.sessions=Object.fromEntries(Object.entries(user.sessions).filter(([,end])=>end>now).slice(-9))
 user.sessions[hash(token)]=now+86400000
 await write(path,user,tag)
 setCookie(uid+'.'+token,86400)
 return res.json({ok:true,recovery:code})
}
export default async function handler(req,res){
 res.setHeader('Cache-Control','private, no-store')
 const fail=(status,error)=>res.status(status).json({error})
 if(req.method!=='POST'||!req.headers['content-type']?.startsWith('application/json'))return fail(405,'JSON POST required')
 if(req.headers['sec-fetch-site']==='cross-site')return fail(403,'Invalid origin')
 const {workspace,action,version,data,member,role}=req.body||{}
 let id
 try{id=await authenticate(req,res,fail)}catch(e){console.error(e.name);return fail(409,'Account change failed. Retry or sign in.')}
 if(typeof id!=='string')return
 const owner=workspace||id
 if(!validId(owner))return fail(400,'Invalid workspace ID')
 const path='ledgers/'+owner+'.json'
 try{
 const result=await get(path,{access:'private',useCache:false})
 const doc=result?await new Response(result.stream).json():{members:{},data:null}
 const mine=owner===id?'owner':doc.members[id]
 if(!mine)return fail(403,'Ask the owner to add your member ID first')
 let tag=result?.blob.etag||null
 if(action!=='read'){
 if(version!==tag)return fail(409,'Workspace changed. Reload before editing.')
 if(action==='team'){
 if(mine!=='owner'||!validId(member)||member===id||!['editor','viewer','remove'].includes(role))return fail(403,'Check member ID and permissions')
 if(role==='remove')delete doc.members[member]
 else doc.members[member]=role
 }else if(action==='save'){
 if(mine==='viewer')return fail(403,'View only')
 if(!valid(data))return fail(400,'Invalid ledger')
 doc.data=data
 }else return fail(400,'Unknown action')
 const body=JSON.stringify(doc)
 if(Buffer.byteLength(body)>3500000)return fail(413,'Workspace exceeds 3.5 MB. Reduce attachments.')
 const saved=await put(path,body,{access:'private',contentType:'application/json',addRandomSuffix:false,allowOverwrite:!!tag,...(tag?{ifMatch:tag}:{})})
 tag=saved.etag
 }
 return res.json({id,owner,role:mine,version:tag,members:mine==='owner'?doc.members:undefined,data:doc.data})
 }catch(e){console.error(e.name);return fail(409,'Cloud operation failed. Reload to check the latest copy.')}
}