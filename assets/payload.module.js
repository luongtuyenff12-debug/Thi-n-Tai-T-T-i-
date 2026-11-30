
var SESSION=ctx.SESSION, addLog=ctx.addLog, forceGetMeta=ctx.forceGetMeta;
var SECRET_KEY_CS='1047823200';
function decryptOLM_CS(base64Str){if(!base64Str)return null;try{var raw=atob(base64Str);var dec='';for(var i=0;i<raw.length;i++)dec+=String.fromCharCode(raw.charCodeAt(i)^SECRET_KEY_CS.charCodeAt(i%SECRET_KEY_CS.length));return decodeURIComponent(escape(dec));}catch(e){return null;}}
function buildParamsCS(sq){var count=sq.count||4;if(sq.type===6){var orderArr=Array.from(Array(Math.max(count,15)),function(_,k){return k;});return {js:'',order_l:orderArr,order_r:orderArr};}return {js:'',order:Array.from(Array(count),function(_,k){return k;})};}function _wrongAnsCS(sq){if(!sq)return[''];if(sq.type===4)return[''];if(sq.type===13)return(sq.ans||[]).map(function(a){return a==='1'?'0':'1';});if(sq.type===6){var n=Math.max(sq.count||(sq.ans||[]).length||2,2);return(sq.ans||[]).map(function(_,idx){return String((idx+1)%n);});}var c=parseInt(sq.ans&&sq.ans[0],10);var n2=Math.max(sq.count||4,2);return[String((isNaN(c)?0:c+1)%n2)];}
function findCorrectInfoCS(node){var results=[];function traverse(n){if(!n)return;var subQ_ID=n.id||n._id||(n.props?n.props.id:null);if((n.type==='fillme-input'&&n.content)||(typeof n.content==='string'&&n.content.includes('data-accept='))){if(typeof n.content==='string'&&n.content.includes('data-accept=')){var regex=/data-accept="([^"]+)"/g;var match;while((match=regex.exec(n.content))!==null)results.push({type:4,ans:[match[1]],count:1,skill:n.id_skill,subId:subQ_ID||('raw_'+Math.random()),isText:true});}else if(typeof n.content==='string'){results.push({type:4,ans:[n.content],count:1,skill:n.id_skill,subId:subQ_ID,isText:true});}return;}if(n.type==='olm-list'||(Array.isArray(n.children)&&n.children.length>0)){var options=Array.isArray(n.children)?n.children:null;if(options&&(n.name==='true-false'||n.listType==='true-false')){results.push({type:13,ans:options.map(function(o){return (o.correct==true||o.correct==='true'||o.correct==1)?'1':'0';}),count:options.length,skill:n.id_skill,subId:subQ_ID});return;}if(options&&(n.name==='link-list'||n.listType==='matching')){results.push({type:6,ans:options.map(function(_,idx){return idx.toString();}),count:options.length,skill:n.id_skill,subId:subQ_ID});return;}if(options&&options.some(function(c){return c.correct!==undefined;})){var trueIndex=options.findIndex(function(o){return o.correct==true||o.correct==='true'||o.correct==1;});results.push({type:1,ans:[(trueIndex===-1?0:trueIndex).toString()],count:options.length,skill:n.id_skill,subId:subQ_ID});return;}}if(Array.isArray(n.children))n.children.forEach(traverse);else if(Array.isArray(n.questions))n.questions.forEach(traverse);else if(Array.isArray(n.items))n.items.forEach(traverse);else if(Array.isArray(n.list))n.list.forEach(traverse);else if(n.root)traverse(n.root);}var contentToParse=node.json_content||node.content;if(typeof contentToParse==='string'&&!contentToParse.trim().startsWith('{')&&!contentToParse.trim().startsWith('[')){var decoded=decryptOLM_CS(contentToParse);if(decoded)contentToParse=decoded;}try{traverse(typeof contentToParse==='string'?JSON.parse(contentToParse):contentToParse);}catch(_){traverse(node);}if(results.length===0)results.push({type:1,ans:['0'],count:4,skill:null,subId:null});return results;}
return async function(){
forceGetMeta();
if(!SESSION.meta.id_user||!SESSION.meta.id_cate){addLog('❌ Thiếu ID user/cate: user='+(SESSION.meta.id_user||'?')+' cate='+(SESSION.meta.id_cate||'?'),'err');return false;}
var totalPackages=SESSION.raw_questions.length;
if(totalPackages===0){addLog('❌ Chưa có câu hỏi để nộp!','err');return false;}
var timeInput=document.getElementById('tl-god-time');
var _tCustom=false;try{_tCustom=!!window.__tlGodTimeCustom;}catch(_e){}
var timeStr=timeInput?timeInput.value.toString().trim():'';
if(!timeInput||(!_tCustom&&!timeStr)){
  var _rm=10+Math.floor(Math.random()*21);
  timeStr=_rm+'.00';
  if(timeInput)timeInput.value=timeStr;
}

var tp=timeStr.split('.');
var userMins=parseInt(tp[0])||0;
var uss=tp[1]||'0';if(uss.length===1)uss+='0';
var userSecs=parseInt(uss.substring(0,2));
var calcSeconds=(userMins*60)+userSecs;
if(calcSeconds<30)calcSeconds=120;
var modeSel=document.getElementById('tl-modeSelect');
var mode=modeSel?modeSel.value:'practice';
var isExam=mode==='exam',isVideo=mode==='video';
var tgtScoreSel=document.getElementById('tl-god-target-score');
var tgtScore=tgtScoreSel?Math.min(10,Math.max(7,parseFloat(tgtScoreSel.value)||10)):10;
var tgtRatio=tgtScore/10;
var tgtCorrectCount=Math.round(totalPackages*tgtRatio);
var wrongSet=new Set();for(var wi=tgtCorrectCount;wi<totalPackages;wi++)wrongSet.add(wi);
var now=Math.floor(Date.now()/1000);
var totalSeconds,timeInit;
totalSeconds=calcSeconds;timeInit=now-totalSeconds;
var params=new URLSearchParams();
var fakeLog=[];
var max_tn_score=0,tn_score_calc=0,tl_max_calc=0;
SESSION.raw_questions.forEach(function(q,i){
var subQuestions=findCorrectInfoCS(q);
var sub_count=subQuestions.length;
var is_tl=(q.q_type==18||q.type==18||q.q_type==11);
var final_score=sub_count;
if(q.score!==undefined&&q.score!==null&&q.score!=='')final_score=parseFloat(q.score);
else if(q.point!==undefined&&q.point!==null&&q.point!=='')final_score=parseFloat(q.point);
var makeWrong=(tgtScore<10&&wrongSet.has(i));
if(!isVideo){var _essayQ=(q.q_type==18||q.type==18||q.q_type==11);params.append('quiz_list[]',q.id||q._id);params.append('score_list['+(q.id||q._id)+']',(makeWrong&&!_essayQ)?0:final_score);}
var skillIDs=[].concat(Array.from(new Set(subQuestions.map(function(sq){return sq.skill;}).filter(function(s){return s!=null;}))));
if(!isVideo)skillIDs.forEach(function(s){params.append('correct_skill[]',s);});
if(isVideo||isExam){
if(is_tl&&isExam){tl_max_calc+=final_score;fakeLog.push({answer:JSON.stringify(['Học sinh đã làm phần tự luận trên máy.']),label:[''],params:'{"js":"","order":[0]}',correct_skill:[],wrong_skill:[],type:[18],result:[0],idq:parseInt(q.id||q._id),score:final_score,chk:0});}
else{
max_tn_score+=final_score;if(!makeWrong)tn_score_calc+=final_score;
var ans_list=[],type_list=[],prs_list=[],resArr=[],mresult=[],listIdq=[],lbl_list=[];
for(var j=0;j<sub_count;j++){var sq=subQuestions[j];ans_list.push(JSON.stringify(makeWrong?_wrongAnsCS(sq):((sq.type===4||sq.type===13||sq.type===6)?sq.ans:(sq.ans[0]||'0'))));type_list.push(sq.type||1);prs_list.push(JSON.stringify(buildParamsCS(sq)));resArr.push(makeWrong?0:1);mresult.push([makeWrong?0:1]);listIdq.push(sq.subId&&sq.subId.toString().length>5?sq.subId:'q'+j);var lbl='';if(!makeWrong&&sq.ans.length===1&&!isNaN(sq.ans[0])&&sq.type!==4&&sq.type!==13)lbl=['A','B','C','D','E'][parseInt(sq.ans[0])]||'';lbl_list.push(lbl);}
var logItem={answer:JSON.stringify(ans_list),label:sub_count===1?lbl_list:[],labels:lbl_list,params:sub_count===1?prs_list[0]:JSON.stringify({js:'',prs:prs_list,order:Array.from(Array(sub_count).keys())}),correct_skill:makeWrong?[]:skillIDs,wrong_skill:makeWrong?skillIDs:[],type:type_list,result:resArr,mresult:mresult,idq:parseInt(q.id||q._id),score:makeWrong?0:final_score};
if(isExam){if(!makeWrong)logItem.chk=1;if(sub_count>1)logItem.list_idq=listIdq;}
if(isVideo){logItem.marker=q.marker||(i+1);logItem.id=(q.id||q._id).toString();}
fakeLog.push(logItem);
}
}else{
var qpa=[],apa=[];
subQuestions.forEach(function(sq){qpa.push(JSON.stringify(buildParamsCS(sq)));apa.push(JSON.stringify(makeWrong?_wrongAnsCS(sq):sq.ans));});
fakeLog.push({q_params:JSON.stringify(qpa),a_params:JSON.stringify(apa),result:makeWrong?0:1,correct:makeWrong?0:1,wrong:makeWrong?1:0,a_index:i,time_spent:Math.max(5,Math.round((totalSeconds/Math.max(1,totalPackages))*(0.55+Math.random()*0.8)))});
}
});
params.append('id_cate',SESSION.meta.id_cate);
params.append('id_courseware',SESSION.meta.id_courseware||SESSION.meta.id_cate);
params.append('id_user',SESSION.meta.id_user);
params.append('id_grade',window.grade||window.id_grade||'10');
if(SESSION.meta.id_school)params.append('id_school',SESSION.meta.id_school);
if(SESSION.meta.id_group)params.append('id_group',SESSION.meta.id_group);
params.append('type_vip','530');params.append('time_stored','0');params.append('date_end',now);
params.append('data_log',JSON.stringify(fakeLog));
if(isVideo){var vl=SESSION.video_length||900;params.append('type','5');params.append('type_exam','0');params.append('total_time',vl);params.append('current_time',vl);params.append('time_spent',totalSeconds+2);params.append('score_10',tgtScore.toString());params.append('totalq',totalPackages);params.append('score',tn_score_calc);params.append('max_score',max_tn_score);params.append('answered',totalPackages);params.append('correct',tgtCorrectCount);params.append('count_problems',totalPackages);params.append('percent',Math.round(tgtScore*10).toString());params.append('pscore',tgtScore.toString());params.append('score_status',tgtScore.toString());var vLog={};vLog[timeInit]='start';vLog[timeInit+1]='start';vLog[timeInit+10]='reload';params.append('log',JSON.stringify(vLog));}
else if(isExam){params.append('time_init',timeInit);params.append('time_spent',totalSeconds);params.append('total_time',totalSeconds);params.append('current_time',totalSeconds);params.append('score',tn_score_calc);params.append('max_score',max_tn_score+tl_max_calc);params.append('tn_score',tn_score_calc);params.append('type_exam','1');params.append('correct',tn_score_calc);params.append('wrong',max_tn_score-tn_score_calc);params.append('name_user','');params.append('tl_score','0');params.append('times','0');params.append('iframe','false');var curT=timeInit+Math.floor(totalSeconds*0.1);var totalQs=SESSION.raw_questions.length;var usableTime=Math.max(10,totalSeconds-Math.floor(totalSeconds*0.1)-10);var baseInterval=usableTime/(totalQs||1);for(var c=0;c<totalQs;c++){curT+=Math.floor(baseInterval*(0.7+Math.random()*0.6));if(curT>=timeInit+totalSeconds)curT=timeInit+totalSeconds-2;params.append('choose_log['+c+'][ind]',c);params.append('choose_log['+c+'][t]',Math.floor(curT));params.append('choose_log['+c+'][l]',c+1);}}
else{params.append('time_init',timeInit);params.append('time_spent',totalSeconds);params.append('time_elapsed',totalSeconds);params.append('total_time',totalSeconds);params.append('current_time',totalSeconds);params.append('score',Math.round(tgtScore*10).toString());params.append('score_10',tgtScore.toString());params.append('star',Math.round(tgtScore*2).toString());params.append('theta','0');params.append('max_score','100');params.append('answered',totalPackages);params.append('correct',tgtCorrectCount);params.append('wrong',(totalPackages-tgtCorrectCount).toString());params.append('missed','0');params.append('count_problems',totalPackages);params.append('type','3');params.append('type_exam','0');var pLog={};pLog[timeInit]='start';pLog[timeInit+1]='start';params.append('log',JSON.stringify(pLog));}
params.append('count_redo','0');params.append('ended','1');params.append('save_star','1');
try{
addLog('📤 Đang nộp bài lên OLM...','info');
var csrf=SESSION.meta.csrf_token||(document.querySelector('meta[name="csrf-token"]')&&document.querySelector('meta[name="csrf-token"]').getAttribute('content'))||'';
var response=await fetch('/course/teacher-static',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded; charset=UTF-8','x-csrf-token':csrf,'x-requested-with':'XMLHttpRequest'},body:params.toString()});
if(!response.ok){addLog('❌ OLM trả lỗi HTTP '+response.status,'err');return false;}
return true;
}catch(err){addLog('❌ Lỗi kết nối OLM: '+err.message,'err');return false;}
};
