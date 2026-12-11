import {createHash,timingSafeEqual} from 'node:crypto';
const db='gva';
const safe=(x)=>typeof x==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,35}$/.test(x);
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&/^[a-f0-9]{64}$/.test(a)&&/^[a-f0-9]{64}$/.test(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const clean=x=>typeof x==='string'?x.normalize('NFKC').trim().replace(/\s+/g,' ').slice(0,128):'';
export default async ({req,res})=>{
try{
if(req.method!=='POST')return res.json({ok:false,message:'POST required.'},405);
const b=req.bodyJson||{},action=b.action,trainingId=b.trainingId,token=b.token;
if(!safe(trainingId)||!['info','register','checkin'].includes(action)||typeof token!=='string'||!/^[a-f0-9]{64}$/.test(token))return res.json({ok:false,message:'Invalid training link.'},400);
const endpoint=process.env.APPWRITE_FUNCTION_API_ENDPOINT,project=process.env.APPWRITE_FUNCTION_PROJECT_ID,key=req.headers['x-appwrite-key'];
if(!endpoint||!project||!key)throw Error('Function configuration unavailable');
const base=endpoint.replace(/\/$/,'');
async function api(path,method='GET',data,auth={ 'X-Appwrite-Key':key }){const r=await fetch(base+path,{method,headers:{'X-Appwrite-Project':project,'Content-Type':'application/json',...auth},...(data?{body:JSON.stringify(data)}:{})});let j={};try{j=await r.json()}catch{}return {status:r.status,data:j,ok:r.ok}}
const path=t=>'/tablesdb/'+db+'/tables/'+t+'/rows',tr=await api(path('trainings')+'/'+trainingId);
if(!tr.ok)return res.json({ok:false,message:'Training link is invalid or no longer available.'},404);
const t=tr.data,mode=action==='info'?b.mode:action;
if(!['register','checkin'].includes(mode)||!same(token,mode==='register'?t.registrationToken:t.checkinToken))return res.json({ok:false,message:'Invalid training link.'},403);
const until=Date.parse(mode==='register'?t.registrationUntil:t.checkinUntil);
if(!Number.isFinite(until)||Date.now()>until)return res.json({ok:false,message:'This '+(mode==='register'?'registration':'check-in')+' link is closed.'},403);
if(action==='info')return res.json({ok:true,training:{name:t.name,description:t.description,date:t.date,time:t.time,competitionDate:t.competitionDate||null,endTime:t.endTime||null},mode});
let memberId=null,name='';
if(b.jwt){if(typeof b.jwt!=='string'||b.jwt.length>8192)return res.json({ok:false,message:'Please sign in again.'},401);
const me=await api('/account','GET',undefined,{'X-Appwrite-JWT':b.jwt});
if(!me.ok||!safe(me.data.$id))return res.json({ok:false,message:'Session could not be verified. Please sign in again.'},401);
memberId=me.data.$id;name=clean(me.data.name);
}else{name=clean(b.name)}
if(!name||name.length<2||/[\x00-\x1f\x7f]/.test(name))return res.json({ok:false,message:'Enter your full name.'},400);
const id=createHash('sha256').update(trainingId+'|'+(memberId?'member:'+memberId:'guest:'+name.toLowerCase())).digest('hex').slice(0,32);
const rows=path('training_attendance'),now=new Date().toISOString();
let old=await api(rows+'/'+id);
if(old.status===404){
const data={trainingId,participantName:name,memberId,kind:memberId?'member':'guest',registeredAt:action==='register'?now:null,checkedInAt:action==='checkin'?now:null};
const made=await api(rows,'POST',{rowId:id,data,permissions:[]});
if(made.ok)return res.json({ok:true,message:action==='register'?'Registration confirmed.':'Attendance confirmed.',kind:data.kind});
if(made.status!==409)throw Error('Unable to save attendance');
old=await api(rows+'/'+id);
}
if(!old.ok||old.data.trainingId!==trainingId)throw Error('Attendance lookup failed');
const field=action==='register'?'registeredAt':'checkedInAt';
if(old.data[field])return res.json({ok:true,message:action==='register'?'Already registered.':'Attendance already confirmed.',kind:old.data.kind});
const updated=await api(rows+'/'+id,'PATCH',{data:{[field]:now}});
if(!updated.ok)throw Error('Unable to update attendance');
return res.json({ok:true,message:action==='register'?'Registration confirmed.':'Attendance confirmed.',kind:old.data.kind});
}catch(e){return res.json({ok:false,message:'Unable to complete this request. Please contact a GVA administrator.'},500)}
};
