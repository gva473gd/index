import {createHash,timingSafeEqual} from 'node:crypto';
const safe=x=>typeof x==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,35}$/.test(x);
const tokenOK=(a,b)=>typeof a==='string'&&typeof b==='string'&&/^[a-f0-9]{64}$/.test(a)&&/^[a-f0-9]{64}$/.test(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
export default async ({req,res})=>{
try{
if(req.method!=='POST')return res.json({ok:false,message:'POST required.'},405);
const b=req.bodyJson||{},action=b.action;
if(!['info','submit'].includes(action)||!safe(b.trainingId)||typeof b.jwt!=='string'||b.jwt.length>8192)return res.json({ok:false,message:'Sign in and use a valid absence link.'},400);
const endpoint=process.env.APPWRITE_FUNCTION_API_ENDPOINT,project=process.env.APPWRITE_FUNCTION_PROJECT_ID,key=req.headers['x-appwrite-key'];
if(!endpoint||!project||!key)throw Error('Configuration unavailable');
async function api(path,method='GET',data,auth={'X-Appwrite-Key':key}){const r=await fetch(endpoint.replace(/\/$/,'')+path,{method,headers:{'X-Appwrite-Project':project,'Content-Type':'application/json',...auth},...(data?{body:JSON.stringify(data)}:{})});let j={};try{j=await r.json()}catch{}return {status:r.status,data:j,ok:r.ok}}
const me=await api('/account','GET',undefined,{'X-Appwrite-JWT':b.jwt});if(!me.ok||!safe(me.data.$id))return res.json({ok:false,message:'Sign in again.'},401);
const path=t=>'/tablesdb/gva/tables/'+t+'/rows',tr=await api(path('trainings')+'/'+b.trainingId);
if(!tr.ok||!tokenOK(b.token,tr.data.absenceToken))return res.json({ok:false,message:'Invalid absence link.'},403);
const t=tr.data,memberId=me.data.$id,id=createHash('sha256').update(b.trainingId+'|absence:'+memberId).digest('hex').slice(0,32),rows=path('training_absences'),old=await api(rows+'/'+id);
if(old.status!==404&&!old.ok)throw Error('Lookup failed');
const open=Number.isFinite(Date.parse(t.absenceUntil))&&Date.now()<=Date.parse(t.absenceUntil);
if(action==='info')return res.json({ok:true,training:{name:t.name,date:t.date,time:t.time,competitionDate:t.competitionDate||null,endTime:t.endTime||null},open,report:old.ok?{reason:old.data.reason,fileName:old.data.fileName,reviewStatus:old.data.reviewStatus,submittedAt:old.data.submittedAt}:null});
if(!open)return res.json({ok:false,message:'Absence reporting is closed.'},403);
if(old.ok&&old.data.reviewStatus!=='Pending')return res.json({ok:false,message:'Your report has already been reviewed. Contact a GVA administrator to amend it.'},409);
const reason=typeof b.reason==='string'?b.reason.trim().slice(0,12000):'';
let fileName=null,fileMime=null,fileData=null;
if(b.file){const f=b.file,allowed={'application/pdf':'.pdf','application/vnd.openxmlformats-officedocument.wordprocessingml.document':'.docx','image/jpeg':'.jpg','image/png':'.png'};if(!f||typeof f.name!=='string'||typeof f.data!=='string'||!allowed[f.mime]||f.data.length>699052||!/^[A-Za-z0-9+/]+={0,2}$/.test(f.data))return res.json({ok:false,message:'Use PDF, DOCX, JPG or PNG up to 512 KB.'},400);const raw=Buffer.from(f.data,'base64');const valid=raw.length>0&&raw.length<=524288&&(f.mime==='application/pdf'?raw.subarray(0,5).toString()==='%PDF-':f.mime==='image/jpeg'?raw[0]===255&&raw[1]===216:f.mime==='image/png'?raw.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])):raw[0]===80&&raw[1]===75);if(!valid)return res.json({ok:false,message:'File type does not match its contents.'},400);fileName=f.name.replace(/[^a-zA-Z0-9_. -]/g,'_').slice(0,170);if(!fileName.toLowerCase().endsWith(allowed[f.mime]))fileName+=allowed[f.mime];fileMime=f.mime;fileData=raw.toString('base64')}
else if(old.ok&&!b.removeFile){fileName=old.data.fileName;fileMime=old.data.fileMime;fileData=old.data.fileData}
if(!reason&&!fileData)return res.json({ok:false,message:'Enter a reason or attach a supporting file.'},400);
const data={trainingId:b.trainingId,memberId,participantName:String(me.data.name||'GVA member').slice(0,128),reason:reason||null,fileName,fileMime,fileData,reviewStatus:'Pending',adminNotes:null,submittedAt:new Date().toISOString()};
const result=old.ok?await api(rows+'/'+id,'PATCH',{data}):await api(rows,'POST',{rowId:id,data,permissions:[]});if(!result.ok)throw Error('Save failed');return res.json({ok:true,message:'Absence report submitted for review.'});
}catch{return res.json({ok:false,message:'Unable to submit absence report. Contact GVA.'},500)}
};