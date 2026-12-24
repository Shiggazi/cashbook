import {get,put} from '@vercel/blob'
import {createHash} from 'node:crypto'
const validId=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x)
const str=x=>typeof x==='string'
function valid(data){
 return Array.isArray(data)&&data.length&&data.every(b=>str(b.name)&&Array.isArray(b.books)&&b.books.length&&b.books.every(t=>
 str(t.name)&&(!t.currency||Intl.supportedValuesOf('currency').includes(t.currency))&&Array.isArray(t.entries)&&t.entries.every(e=>
 Number.isSafeInteger(e.amount)&&e.amount!==0&&str(e.date)&&/^\d{4}-\d\d-\d\d$/.test(e.date)&&['party','note','category','mode'].every(k=>str(e[k]))&&(!e.receipt||str(e.receipt)&&/^data:(image\/(jpeg|png|webp)|application\/pdf);base64,[A-Za-z0-9+/]+=*$/.test(e.receipt)))))
}
export default async function handler(req,res){
 res.setHeader('Cache-Control','private, no-store')
 const fail=(status,error)=>res.status(status).json({error})
 if(req.method!=='POST'||!req.headers['content-type']?.startsWith('application/json'))return fail(405,'JSON POST required')
 const {key,workspace,action,version,data,member,role}=req.body||{}
 if(!str(key)||!/^ll_[a-f0-9]{64}$/.test(key))return fail(401,'Enter your complete secret key')
 const id=createHash('sha256').update(key).digest('hex').slice(0,32)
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