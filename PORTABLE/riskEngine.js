function clampRisk(value){
return Math.max(0,Math.min(100,Math.round(Number(value)||0)));
}

function calculateRisk(data){
let score=0;
let ports=Array.isArray(data?.ports)?data.ports:[];
let vulns=Array.isArray(data?.vulns)?data.vulns:[];

score+=Math.min(45,vulns.length*12);

ports.forEach(p=>{
if([23,445,3389,3306,5900,6379,27017,9200,1433,1521,5432].includes(p)) score+=8;
else if([21,22,25,110,143].includes(p)) score+=5;
else if([80,443,53].includes(p)) score+=2;
});

if(data?.reputation){
let confidence=Number(data.reputation.confidence||0);
let maliciousSources=Number(data.reputation.maliciousSources||0);
score+=Math.round(confidence*0.45);
if(maliciousSources>=2) score+=10;
if(maliciousSources>=4) score+=8;
}

if(data?.passiveDns){
let uniqueIps=Number(data.passiveDns.uniqueIps||0);
let uniqueAsn=Number(data.passiveDns.uniqueAsn||0);
let certSubdomainCount=Number(data.passiveDns.certSubdomainCount||0);
if(uniqueIps>=3) score+=6;
if(uniqueAsn>=2) score+=8;
if(certSubdomainCount>=30) score+=6;
}

if(data?.analystFeedback){
let tp=Number(data.analystFeedback.true_positive||0);
let fp=Number(data.analystFeedback.false_positive||0);
if(tp+fp>=3 && tp>fp) score+=8;
if(tp+fp>=3 && fp>tp) score-=12;
}

return clampRisk(score);
}

function updateThreat(input,options){
let bar=document.getElementById("threatBar");
let level=document.getElementById("threatLevel");
let hint=document.getElementById("threatHint");
if(!bar || !level) return;

let score=0;
if(typeof input==="number"){
score=clampRisk(input);
}else if(input && typeof input==="object"){
if(typeof input.score==="number") score=clampRisk(input.score);
else score=clampRisk(calculateRisk(input));
}

let hasScans=Boolean(options?.hasScans);
if(!hasScans && score<=0){
bar.style.width="0%";
bar.style.background="#24435f";
level.innerText="NO SCAN YET";
if(hint) hint.innerText="Run any scan to generate a live risk score from recent history.";
return;
}

bar.style.width=score+"%";

if(score>=80){
bar.style.background="#ff4d6a";
level.innerText="CRITICAL";
if(hint) hint.innerText="Immediate attention recommended. Recent scans show multiple high-risk findings.";
}
else if(score>=55){
bar.style.background="#ff9a2f";
level.innerText="HIGH";
if(hint) hint.innerText="Recent scan history indicates elevated risk that should be reviewed soon.";
}
else if(score>=25){
bar.style.background="#ffd84d";
level.innerText="MEDIUM";
if(hint) hint.innerText="Some warnings are present. Keep monitoring and verify exposed findings.";
}
else{
bar.style.background="#42d77d";
level.innerText="LOW";
if(hint) hint.innerText="Recent scan history looks mostly clean with limited warning signals.";
}
}
