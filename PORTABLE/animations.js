function updateClock(){
let clock=document.getElementById("clock");
if(!clock) return;
let now=new Date();
clock.innerText=now.toLocaleString(undefined,{
year:"numeric",
month:"short",
day:"2-digit",
hour:"2-digit",
minute:"2-digit",
second:"2-digit",
hour12:true
});
}
setInterval(updateClock,1000);
updateClock();

function startGlitch(){
let title=document.getElementById("brandTitle");
if(!title) return;
let base=title.innerText;
let chars="01#@$%/\\<>[]";
setInterval(()=>{
if(Math.random()<0.55) return;
let i=Math.floor(Math.random()*base.length);
let ch=chars[Math.floor(Math.random()*chars.length)];
let temp=base.slice(0,i)+ch+base.slice(i+1);
title.innerText=temp;
setTimeout(()=>{ title.innerText=base; }, 70);
},160);
}

function pulseTerminals(){
setInterval(()=>{
if(Math.random()<0.45) return;
document.querySelectorAll(".terminal").forEach(t=>{
t.style.boxShadow="inset 0 0 26px rgba(39,176,255,0.22), 0 0 20px rgba(39,176,255,0.2), inset 0 0 42px rgba(255,53,93,0.12)";
setTimeout(()=>{ t.style.boxShadow="inset 0 0 26px rgba(39,176,255,0.12), inset 0 0 40px rgba(255,53,93,0.06)"; },130);
});
},980);
}

function shockFx(){
setInterval(()=>{
if(Math.random()<0.82) return;
document.body.classList.add("shock");
setTimeout(()=>document.body.classList.remove("shock"),190);
},1500);
}

startGlitch();
pulseTerminals();
shockFx();
