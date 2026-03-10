function calculateRisk(data){
let score=0;

if(data.vulns?.length) score+=60;

data.ports?.forEach(p=>{
if([23,445,3389,3306,5900,6379,27017].includes(p)) score+=25;
if([21,22,25].includes(p)) score+=15;
});

if(score>100) score=100;
return score;
}

function updateThreat(score){
let bar=document.getElementById("threatBar");
let level=document.getElementById("threatLevel");
if(!bar || !level) return;

bar.style.width=score+"%";

if(score>75){
bar.style.background="red";
level.innerText="CRITICAL";
}
else if(score>45){
bar.style.background="orange";
level.innerText="HIGH";
}
else{
bar.style.background="lime";
level.innerText="LOW";
}
}
