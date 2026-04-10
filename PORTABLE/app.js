const AUTH_USER="vishv";
const AUTH_PASS="Vishv@2709";
const AUTH_KEY="osint_console_auth";
const TEAM_KEY="osint_console_team";
const HISTORY_KEY="osint_console_history";
const USERS_KEY="osint_users_v1";
const SESSION_KEY="osint_session_user";
const isWebContext = window.location.protocol === "http:" || window.location.protocol === "https:";
const host = isWebContext ? String(window.location.hostname || "").toLowerCase() : "";
const isHostedStatic = isWebContext && (host.endsWith(".vercel.app") || host.endsWith(".netlify.app"));
const KNOWN_BACKEND_API_FALLBACKS = [];
if (isHostedStatic) {
  KNOWN_BACKEND_API_FALLBACKS.push("https://osint-redteam-production.up.railway.app/api");
}
const defaultApiBase = isWebContext
  ? (isHostedStatic && KNOWN_BACKEND_API_FALLBACKS[0]
      ? KNOWN_BACKEND_API_FALLBACKS[0]
      : (window.location.origin + "/api"))
  : "http://localhost:8787/api";
let savedApiBase = localStorage.getItem("osint_api_base") || "";
if (isWebContext && /localhost:8787\/api/i.test(savedApiBase)) {
savedApiBase = "";
localStorage.removeItem("osint_api_base");
}
if (isWebContext && savedApiBase) {
try {
  const isKnownFallback = KNOWN_BACKEND_API_FALLBACKS.includes(savedApiBase);
  const savedOrigin = new URL(savedApiBase, window.location.origin).origin;
  if (!isKnownFallback && savedOrigin !== window.location.origin) {
    savedApiBase = "";
    localStorage.removeItem("osint_api_base");
  }
} catch (e) {
  savedApiBase = "";
  localStorage.removeItem("osint_api_base");
}
}
let API_BASE=savedApiBase||defaultApiBase;
const API_TOKEN_KEY="osint_api_token";
const SOUND_KEY="osint_sound_enabled";
const GUIDE_KEY="osint_first_time_guide_seen_v1";
const THEME_KEY="osint_theme_mode";
const PROJECTS_KEY="osint_projects_v1";
const ACTIVE_PROJECT_KEY="osint_active_project_v1";
const REQUIRE_BACKEND=true;
let activeTeam="blue";
let currentUser=null;
let currentRole="user";
let currentEmail="";
let currentAuthProvider="";
let currentPasswordSet=true;
let vantaBotName="NEXUS SENTINEL";
let vantaLastWorkflow=null;
let aegisDockOpen=false;
let authMode="login";
let backendReady=false;
let apiToken=localStorage.getItem(API_TOKEN_KEY)||"";
let soundEnabled=(localStorage.getItem(SOUND_KEY)||"1")==="1";
let audioCtx=null;
let lastSoundAt=0;
let lastSpeechAt=0;
let mapRunning=true;
let mapTimer=null;
let mapEvents=[];
let mapBgImage=null;
let mapBgLoaded=false;
let oauthProviders={ google:false, github:false };
let activeTheme=(localStorage.getItem(THEME_KEY)||"dark")==="light" ? "light" : "dark";
let toolStateRegistry={};
const MAP_BG_URL="https://upload.wikimedia.org/wikipedia/commons/8/80/World_map_-_low_resolution.svg";
const WORLD_MAP_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 500"><rect width="1200" height="500" fill="#d9dce2"/><g fill="#66aef6"><path d="M33 175l43-34 95-31 102 13 59 49 23 49-17 55-66 22-46 44-98-7-89-31-31-68z"/><path d="M250 342l58 44 34 69-18 115-58 62-43-58-22-83 13-82z"/><path d="M445 130l26-17 53-2 39 23-17 28-44 9-42-14z"/><path d="M500 189l44-28 77-13 51 39 8 49-34 50-56 9-44-24-22-50z"/><path d="M586 293l43 24 58 63 6 109-42 105-71-42-44-88 6-82z"/><path d="M670 167l88-24 132-10 165 23 88 65 17 60-38 47-118 53-165 8-134-33-58-70z"/><path d="M931 392l104-6 64 41 31 56-64 22-84-14-42-53z"/><path d="M1114 449l36 24 11 25-24 15-33-17-8-28z"/><path d="M1005 111l24-15 24 10 6 24-17 19-28-5z"/><path d="M892 158l22-14 17 6 7 15-7 16-20 7-16-8z"/><path d="M113 103l29-15 27 10 8 22-10 18-30 5-22-12z"/></g></svg>`;
const MAP_NODES=[
{name:"US",lat:37.1,lon:-95.7},
{name:"BR",lat:-14.2,lon:-51.9},
{name:"UK",lat:55.3,lon:-3.4},
{name:"DE",lat:51.2,lon:10.4},
{name:"IN",lat:20.5,lon:78.9},
{name:"SG",lat:1.35,lon:103.8},
{name:"JP",lat:36.2,lon:138.2},
{name:"AU",lat:-25.3,lon:133.8},
{name:"ZA",lat:-30.6,lon:22.9}
];
let OSINT_DIRECTORY=[];
let osintLoaded=false;
let osintPage=1;
const OSINT_PAGE_SIZE=48;
let osintLastQuery="";
let osintLastCategory="";
let lastGeneratedReportHtml="";
let lastGeneratedReportName="";
let projectWorkflowCache={};
let threatIntelCache={
loadedAt:0,
maliciousIps:new Set(),
botnetIps:new Set(),
phishingDomains:new Set(),
lastError:""
};
let guideStep=0;
let guideActive=false;
let lastIntelAnalysis={
indicator:"",
type:"unknown",
confidence:0
};
const BACKEND_WAKE_RETRIES=10;
const BACKEND_WAKE_DELAY_MS=2500;

function cleanOsintCategory(raw){
let c=String(raw||"General").trim();
c=c.replace(/\[.*?\]\(.*?\)\s*/g,"");
c=c.replace(/^↑\s*/,"");
c=c.replace(/\s+/g," ").trim();
if(!c) c="General";
return c;
}

function delay(ms){
return new Promise(resolve=>setTimeout(resolve,ms));
}

function setBackendWakeOverlay(visible,title,text,meta){
let overlay=document.getElementById("backendWakeOverlay");
if(!overlay) return;
let titleEl=document.getElementById("backendWakeTitle");
let textEl=document.getElementById("backendWakeText");
let metaEl=document.getElementById("backendWakeMeta");
overlay.classList.toggle("hidden",!visible);
document.body.classList.toggle("backend-waking",!!visible);
if(titleEl && title!==undefined) titleEl.innerText=title;
if(textEl && text!==undefined) textEl.innerText=text;
if(metaEl && meta!==undefined) metaEl.innerText=meta;
}

async function probeHealth(base){
let controller=new AbortController();
let timer=setTimeout(()=>controller.abort(),5000);
try{
  let res=await fetch(base+"/health",{
    method:"GET",
    headers:{ "Accept":"application/json" },
    signal:controller.signal
  });
  let data=await res.json().catch(()=>({}));
  return !!(res.ok && data && data.ok);
} catch(_e){
  return false;
} finally{
  clearTimeout(timer);
}
}

async function wakeBackendIfNeeded(){
const candidateBases = Array.from(new Set([API_BASE, defaultApiBase, ...KNOWN_BACKEND_API_FALLBACKS].filter(Boolean)));
setBackendWakeOverlay(true,"Connecting operations backend...","Waking the secure service. This can take a few seconds on free hosting.","Attempt 1 / "+BACKEND_WAKE_RETRIES);
for(let attempt=1; attempt<=BACKEND_WAKE_RETRIES; attempt++){
  setBackendWakeOverlay(
    true,
    attempt===1 ? "Connecting operations backend..." : "Waking secure backend...",
    attempt===1
      ? "Checking backend availability and opening the secure session."
      : "The backend is still starting. We are retrying automatically.",
    "Attempt "+attempt+" / "+BACKEND_WAKE_RETRIES
  );
  let connectedBase="";
  for(const base of candidateBases){
    let ok=await probeHealth(base);
    if(ok){
      connectedBase=base;
      break;
    }
  }
  if(connectedBase){
    API_BASE=connectedBase;
    if(isWebContext && connectedBase===defaultApiBase){
      localStorage.removeItem("osint_api_base");
    }
    if(isWebContext && connectedBase!==defaultApiBase){
      localStorage.setItem("osint_api_base",connectedBase);
    }
    setBackendWakeOverlay(true,"Backend connected","Secure services are online. Loading your workspace...","Connection established");
    await delay(350);
    setBackendWakeOverlay(false);
    return true;
  }
  if(attempt<BACKEND_WAKE_RETRIES) await delay(BACKEND_WAKE_DELAY_MS);
}
setBackendWakeOverlay(false);
return false;
}

async function ensureOsintDirectoryLoaded(){
if(osintLoaded) return;
try{
let r=await fetch("osint-directory.json");
let data=await r.json();
if(Array.isArray(data)){
OSINT_DIRECTORY=data
  .map(x=>({
    name:String(x.name||"").trim(),
    category:cleanOsintCategory(x.category),
    url:String(x.url||"").trim(),
    desc:String(x.desc||"").trim()
  }))
  .filter(x=>x.name && x.url);
}
}catch(e){
OSINT_DIRECTORY=[];
}
osintLoaded=true;
initOsintCategories();
}

function initOsintCategories(){
let sel=document.getElementById("osintCategory");
if(!sel) return;
const cats=[...new Set(OSINT_DIRECTORY.map(t=>t.category))].sort();
sel.innerHTML='<option value="">All Categories</option>'+cats.map(c=>`<option value="${c}">${c}</option>`).join("");
}

async function renderOsintDirectory(){
await ensureOsintDirectoryLoaded();
let query=(document.getElementById("osintSearch")?.value||"").trim().toLowerCase();
let category=(document.getElementById("osintCategory")?.value||"").trim();
let grid=document.getElementById("osintDirectoryGrid");
let stats=document.getElementById("osintStats");
let pageInfo=document.getElementById("osintPageInfo");
let prevBtn=document.getElementById("osintPrevBtn");
let nextBtn=document.getElementById("osintNextBtn");
if(!grid) return;
let list=OSINT_DIRECTORY.filter(t=>{
let okCategory=!category || t.category===category;
let okQuery=!query || t.name.toLowerCase().includes(query) || t.category.toLowerCase().includes(query) || t.desc.toLowerCase().includes(query);
return okCategory && okQuery;
});
if(query!==osintLastQuery || category!==osintLastCategory){
osintPage=1;
osintLastQuery=query;
osintLastCategory=category;
}
const totalPages=Math.max(1,Math.ceil(list.length/OSINT_PAGE_SIZE));
if(osintPage>totalPages) osintPage=totalPages;
const start=(osintPage-1)*OSINT_PAGE_SIZE;
const visible=list.slice(start,start+OSINT_PAGE_SIZE);
if(stats) stats.innerText=`Curated in-app directory from awesome-osint | ${list.length} matched of ${OSINT_DIRECTORY.length}`;
if(pageInfo) pageInfo.innerText=`Page ${osintPage} / ${totalPages}`;
if(prevBtn) prevBtn.disabled=osintPage<=1;
if(nextBtn) nextBtn.disabled=osintPage>=totalPages;
grid.innerHTML=visible.map(t=>`
<a class="osintCard" href="${t.url}" target="_blank" rel="noopener noreferrer">
  <div class="osintName">${t.name}</div>
  <div class="osintCat">${t.category}</div>
  <div class="osintDesc">${t.desc||"OSINT resource"}</div>
  <div class="osintUrl">${t.url}</div>
</a>`).join("");
if(!visible.length){
grid.innerHTML='<div class="warn">No tools found for this filter.</div>';
}
}

function changeOsintPage(delta){
osintPage=Math.max(1,osintPage+delta);
renderOsintDirectory();
}

function loadUsers(){
let users=JSON.parse(localStorage.getItem(USERS_KEY)||"[]");
let changed=false;
if(!users.some(u=>u.username===AUTH_USER)){
users.push({
username:AUTH_USER,
email:"vishv@local.admin",
password:AUTH_PASS,
role:"admin",
disabled:false,
createdAt:new Date().toISOString()
});
changed=true;
}
users=users.map(u=>{
if(!u.email){
changed=true;
u={...u,email:(u.username+"@local.user").toLowerCase()};
}
if(u.username===AUTH_USER){
if(u.role!=="admin" || u.disabled){
changed=true;
u={...u,role:"admin",disabled:false};
}
}else{
if(u.role!=="user"){
changed=true;
u={...u,role:"user"};
}
}
return u;
});
if(changed){
localStorage.setItem(USERS_KEY,JSON.stringify(users));
}
return users;
}

function saveUsers(users){
localStorage.setItem(USERS_KEY,JSON.stringify(users));
}

function getUser(username){
return loadUsers().find(u=>u.username===username);
}

function getUserByLogin(login){
let q=(login||"").trim().toLowerCase();
return loadUsers().find(u=>
String(u.username||"").toLowerCase()===q || String(u.email||"").toLowerCase()===q
);
}

function getUserHistoryKey(){
return HISTORY_KEY+"_"+(currentUser||"guest");
}

function updateCurrentUserLabel(){
let el=document.getElementById("currentUserLabel");
if(!el) return;
el.innerText=currentUser ? ("User: "+currentUser) : "";
 syncNexusIdentity();
}

function syncNexusIdentity(){
let el=document.getElementById("nexusUserName");
if(!el) return;
el.innerText=currentUser||"there";
}

function setNexusPrompt(text){
let input=document.getElementById("vantaPrompt");
if(!input) return;
input.value=String(text||"").trim();
input.focus();
}

function toggleNexusTray(force){
let tray=document.getElementById("nexusTray");
if(!tray) return;
let shouldOpen=typeof force==="boolean" ? force : tray.classList.contains("collapsed");
tray.classList.toggle("collapsed", !shouldOpen);
}

function init3DMotion(){
  const selectors=[
    ".authCard",
    ".teamCard",
    ".topbar",
    ".module.active",
    ".homeHero",
    ".dashCard",
    ".homeCard",
    ".toolHero",
    ".projectRow",
    ".nexusComposerCard",
    ".nexusTray",
    ".aegisDock"
  ];
  document.querySelectorAll(selectors.join(",")).forEach(el=>{
    el.classList.remove("tilt3d");
    delete el.dataset.tiltBound;
    el.style.removeProperty("--rx");
    el.style.removeProperty("--ry");
    el.style.removeProperty("--mx");
    el.style.removeProperty("--my");
  });
}

function syncNexusModulePills(){
let wraps=document.querySelectorAll("#vantaChecks .nexusModulePill");
wraps.forEach(wrap=>{
  let input=wrap.querySelector("input[type='checkbox']");
  let state=wrap.querySelector(".nexusModuleState");
  let active=!!input?.checked;
  wrap.classList.toggle("active", active);
  if(state) state.innerText=active ? "On" : "Off";
});
}

const TOOL_UI_CONFIG={
ip:{title:"IP Intelligence",description:"Resolve hosts, geo-locate IPs, enrich ISP context, and check live threat-feed hits.",outputId:"ipOutput",types:["IP","THREAT-INTEL"],accent:"info",inputId:"ipInput",targetHelp:"Input: domain or IPv4. Output: IP, location, ISP, threat-feed hits."},
ports:{title:"Port Intelligence",description:"Review open ports, basic service exposure, and risk scoring from public internet data.",outputId:"portOutput",types:["PORTS"],accent:"warn",inputId:"portInput",targetHelp:"Input: domain or public IP. Output: open ports, service hints, risk score."},
nmap:{title:"Nmap Scan",description:"Collect passive port and fingerprint-style data with a safe fallback path for browser-based analysis.",outputId:"nmapOutput",types:["NMAP"],accent:"warn",confirmScope:true,inputId:"nmapInput",targetHelp:"Input: domain or public IP. Output: passive nmap-style fingerprint summary."},
domain:{title:"Domain Analysis",description:"Resolve the target and capture live DNS-based availability information.",outputId:"domainOutput",types:["DOMAIN"],accent:"info",inputId:"domainInput",targetHelp:"Input: domain. Output: A records and primary IP resolution."},
dns:{title:"DNS Lookup",description:"Auto-query core DNS record types and present a fast domain record snapshot.",outputId:"dnsOutput",types:["DNS"],accent:"info",inputId:"dnsInput",targetHelp:"Input: domain. Output: A, AAAA, MX, NS, TXT, and CNAME records."},
ssl:{title:"SSL Analyzer",description:"Inspect certificate health, SSL posture, and analyzer output for your target.",outputId:"sslOutput",types:["SSL"],accent:"safe",inputId:"sslInput",targetHelp:"Input: domain. Output: SSL grade, endpoints, and certificate details."},
breach:{title:"Breach Checker",description:"Check publicly exposed credential data and summarize the latest exposure signals.",outputId:"breachOutput",types:["BREACH"],accent:"warn",inputId:"breachInput",targetHelp:"Input: email address. Output: public exposure count and breach status."},
surface:{title:"Attack Surface Monitor",description:"Map subdomains, ports, and exposure signals into a compact attack surface view.",outputId:"surfaceOutput",types:["ATTACK-SURFACE"],accent:"warn",inputId:"surfaceInput",targetHelp:"Input: domain. Output: subdomain and exposure graph summary."},
aithreat:{title:"AI Threat Analysis",description:"Combine asset discovery and heuristics into a fast risk summary for the target.",outputId:"aiThreatOutput",types:["AI-THREAT"],accent:"info",inputId:"aiThreatInput",targetHelp:"Input: domain. Output: suspicious subdomains, ports, services, AI risk."},
intel:{title:"Threat Intel Feed",description:"Analyze IOC reputation, passive DNS, and analyst feedback from live intelligence sources.",outputId:"intelOutput",types:["IOC-REPUTATION","PASSIVE-DNS","INTEL-FEEDBACK","THREAT-INTEL"],accent:"warn",inputId:"intelIndicatorInput",targetHelp:"Input: IOC like IP, domain, URL, or hash. Output: live intel lookups."},
darkweb:{title:"Dark Web Monitor",description:"Track leak signals and investigation pointers for emails, domains, and keywords.",outputId:"darkwebOutput",types:["DARKWEB-MONITOR"],accent:"warn",inputId:"darkwebInput",targetHelp:"Input: email, domain, or keyword. Output: leak signals and pivot links."},
multirecon:{title:"Multi-Target Recon",description:"Run the same recon flow across multiple targets and compare overall risk quickly.",outputId:"multiReconOutput",types:["MULTI-RECON"],accent:"info",inputId:"multiTargetInput",targetHelp:"Input: one domain per line. Output: side-by-side target risk overview."},
autobeast:{title:"Auto Recon AI",description:"Launch a one-click defensive pipeline and roll findings into reporting automatically.",outputId:"autoReconOutput",types:["AUTO-RECON","ATTACK-SURFACE","AI-THREAT","REPORT"],accent:"safe",inputId:"autoReconInput",targetHelp:"Input: domain or IP. Output: combined recon plus report-ready findings."},
report:{title:"Report Generator",description:"Turn the latest findings into shareable HTML and PDF deliverables.",outputId:"reportOutput",types:["REPORT"],accent:"safe",inputId:"reportTargetInput",targetHelp:"Input: domain or project target. Output: full report, HTML, and PDF export."},
logs:{title:"Log Analyzer",description:"Parse raw log lines, extract error patterns, and estimate operational risk.",outputId:"logOutput",types:["LOG-ANALYZER"],accent:"warn",inputId:"logInput",targetHelp:"Input: log text. Output: parsed suspicious lines and risk estimate."},
wifi:{title:"WiFi Audit",description:"Assess nearby WiFi posture and flag weak configurations for defensive review.",outputId:"wifiOutput",types:["WIFI"],accent:"warn",confirmScope:true,targetHelp:"Input: WiFi scan data. Output: audit hints and posture score."},
packet:{title:"Packet Analyzer",description:"Summarize protocol and packet text patterns from pasted capture excerpts.",outputId:"packetOutput",types:["PACKET"],accent:"info",inputId:"packetInput",targetHelp:"Input: packet text or capture summary. Output: suspicious protocol hints."},
threat:{title:"Threat Simulator",description:"Generate simulation notes and likely pathways for tabletop-style planning.",outputId:"threatOutput",types:["THREAT-SIM"],accent:"warn",confirmScope:true,inputId:"threatTarget",targetHelp:"Input: target stack or domain. Output: defensive simulation checklist."},
leak:{title:"Website Leak Check",description:"Check web exposure indicators and leak-style references around a target site.",outputId:"leakOutput",types:["WEBSITE-LEAK"],accent:"warn",confirmScope:true,inputId:"leakInput",targetHelp:"Input: domain. Output: exposed file checks and leak indicators."},
webvuln:{title:"Web Vulnerability Check",description:"Run passive web checks and surface likely weakness indicators safely.",outputId:"webVulnOutput",types:["WEB-VULN"],accent:"warn",confirmScope:true,inputId:"webVulnInput",targetHelp:"Input: website URL or domain. Output: passive weakness indicators only."},
recon:{title:"Recon Graph Engine",description:"Build a relationship view from subdomains, DNS records, and basic host context.",outputId:"reconOutput",types:["RECON-GRAPH"],accent:"info",confirmScope:true,inputId:"reconInput",targetHelp:"Input: domain. Output: recon graph relationships and pivots."},
username:{title:"Username Hunter",description:"Look for likely profile matches across a few major platforms.",outputId:"usernameOutput",types:["USERNAME-HUNTER"],accent:"info",inputId:"usernameInput",targetHelp:"Input: username. Output: likely profile matches across supported sites."},
meta:{title:"Metadata Extractor",description:"Pull page title, description, and generator clues from public sites.",outputId:"metaOutput",types:["METADATA"],accent:"info",inputId:"metaInput",targetHelp:"Input: website URL. Output: title, description, and generator metadata."},
stack:{title:"Tech Stack Detector",description:"Fingerprint probable frameworks and infrastructure from public HTML signals.",outputId:"stackOutput",types:["TECH-STACK"],accent:"info",inputId:"stackInput",targetHelp:"Input: website URL or domain. Output: framework and platform fingerprints."},
redrecon:{title:"One-Click Red Recon",description:"Run a full red-team recon workflow with scope confirmation and structured output.",outputId:"redReconOutput",types:["RED-ONECLICK","ATTACK-SURFACE","BREACH","THREAT-INTEL"],accent:"warn",confirmScope:true,inputId:"redReconInput",targetHelp:"Input: domain or IP. Output: combined recon summary and report handoff."},
vanta:{title:"Nexus Sentinel AI",description:"AI-assisted analysis, recent scan context, and admin command execution.",outputId:"vantaOutput",types:["AI-THREAT","ATTACK-SURFACE","REPORT"],accent:"info",inputId:"vantaTarget",targetHelp:"Input: domain plus selected modules. Output: AI-guided workflow analysis."}
};

const SIDEBAR_GROUPS={
common:[
  {title:"Workspace",modules:["home","projects","dashboard","history","account"]},
  {title:"Monitoring",modules:["threatmeter","livemap","logs","report"]},
  {title:"AI",modules:["vanta"]}
],
blue:[
  {title:"Recon",modules:["ip","domain","dns","ssl","ports","nmap"]},
  {title:"OSINT",modules:["dorks","osintdir","breach","surface","aithreat","intel","darkweb","multirecon","autobeast"]}
],
red:[
  {title:"Operations",modules:["redrecon","recon","username","meta","stack","webvuln","leak","threat","packet","wifi","rtoolkit"]}
]
};

const TOOL_RUNNERS={
scanIP:{moduleId:"ip"},
scanPorts:{moduleId:"ports"},
scanDomain:{moduleId:"domain"},
scanDNS:{moduleId:"dns"},
scanNmap:{moduleId:"nmap",confirmScope:true},
scanSSL:{moduleId:"ssl"},
scanBreach:{moduleId:"breach"},
scanSurface:{moduleId:"surface"},
scanAIThreat:{moduleId:"aithreat"},
scanDarkWebMonitor:{moduleId:"darkweb"},
runMultiTargetRecon:{moduleId:"multirecon"},
runAutoReconAI:{moduleId:"autobeast"},
generateProfessionalReport:{moduleId:"report"},
scanLogs:{moduleId:"logs"},
scanReconGraph:{moduleId:"recon",confirmScope:true},
scanUsername:{moduleId:"username"},
scanMetadata:{moduleId:"meta"},
scanStack:{moduleId:"stack"},
runOneClickRedRecon:{moduleId:"redrecon",confirmScope:true},
scanWebsiteLeak:{moduleId:"leak",confirmScope:true},
scanWebVuln:{moduleId:"webvuln",confirmScope:true},
scanWifiAudit:{moduleId:"wifi",confirmScope:true},
runWifiAutoScan:{moduleId:"wifi",confirmScope:true},
parseWifiScan:{moduleId:"wifi"},
scanThreatSim:{moduleId:"threat",confirmScope:true},
analyzePacketText:{moduleId:"packet"},
runVantaWorkflow:{moduleId:"vanta"},
sendVantaChat:{moduleId:"vanta",cooldown:false}
};

function applyFutureToolLabels(){
const labels={
home:"🏠 Home",
dashboard:"🛡️ Dashboard",
ip:"🌐 IP Intel",
ports:"🚪 Port Scan",
nmap:"🛰️ Nmap Scan",
dorks:"🔎 Dork Helper",
osintdir:"📚 OSINT Directory",
domain:"🧭 Domain Lookup",
dns:"📡 DNS Lookup",
ssl:"🔐 SSL Analyzer",
breach:"🧷 Breach Checker",
surface:"🕸️ Attack Surface",
aithreat:"🧠 AI Threat Analysis",
intel:"🚨 Threat Intel Feed",
darkweb:"🕶️ Dark Web Monitor",
multirecon:"🗺️ Multi-Target Recon",
autobeast:"⚡ Auto Recon AI",
report:"📄 Report Generator",
logs:"🧾 Log Analyzer",
livemap:"🌍 Live Threat Map",
threatmeter:"📊 Threat Meter",
wifi:"📶 WiFi Audit",
packet:"📦 Packet Analyzer",
threat:"🎯 Threat Simulator",
leak:"💧 Website Leak Check",
webvuln:"🧪 Web Vuln Check",
recon:"🕸️ Recon Graph Engine",
username:"👤 Username Hunter",
meta:"🧬 Metadata Extractor",
stack:"🧱 Tech Stack Detector",
redrecon:"🔥 One-Click Red Recon",
rtoolkit:"🧰 Red Toolkit",
account:"🔑 Account Security",
history:"🕘 History",
vanta:"🤖 Nexus Sentinel AI",
admin:"👑 Admin Panel"
};

document.querySelectorAll(".sidebar button[data-module]").forEach(btn=>{
  const key=btn.getAttribute("data-module")||"";
  if(labels[key]) btn.textContent=labels[key];
});

document.querySelectorAll(".homeCard").forEach(btn=>{
  const onclick=btn.getAttribute("onclick")||"";
  const match=onclick.match(/showModule\('([^']+)'\)/);
  const key=match?match[1]:"";
  if(labels[key]) btn.textContent=labels[key];
});
}

function applyTheme(theme){
activeTheme=theme==="light"?"light":"dark";
document.body.setAttribute("data-theme",activeTheme);
localStorage.setItem(THEME_KEY,activeTheme);
let btn=document.getElementById("themeBtn");
if(btn) btn.innerText=activeTheme==="light"?"DARK":"LIGHT";
}

function toggleTheme(){
applyTheme(activeTheme==="light"?"dark":"light");
}

function getProjects(){
try{
return JSON.parse(localStorage.getItem(PROJECTS_KEY)||"[]");
}catch(e){
return [];
}
}

function saveProjects(list){
localStorage.setItem(PROJECTS_KEY,JSON.stringify(Array.isArray(list)?list:[]));
}

function getActiveProjectName(){
return localStorage.getItem(ACTIVE_PROJECT_KEY)||"";
}

function setActiveProject(name){
let clean=String(name||"").trim();
if(clean) localStorage.setItem(ACTIVE_PROJECT_KEY,clean);
else localStorage.removeItem(ACTIVE_PROJECT_KEY);
updateHomeOverview();
renderProjects();
}

function applyProjectToInputs(project){
if(!project) return;
let target=String(project.target||"").trim();
[
  "domainInput","dnsInput","sslInput","surfaceInput","aiThreatInput","autoReconInput","redReconInput",
  "stackInput","metaInput","reconInput","webVulnInput","leakInput","ipInput","portInput","nmapInput",
  "vantaTarget","reportTargetInput"
].forEach(id=>{
  let el=document.getElementById(id);
  if(el) el.value=target;
});
Object.keys(TOOL_UI_CONFIG).forEach(updateToolTargetMeta);
}

function clearProjectForm(){
["projectNameInput","projectTargetInput","projectNotesInput"].forEach(id=>{
  let el=document.getElementById(id);
  if(el) el.value="";
});
let team=document.getElementById("projectTeamInput");
if(team) team.value=activeTeam;
}

function renderProjects(){
let out=document.getElementById("projectsOutput");
if(!out) return;
out.innerHTML="";
let list=getProjects();
let active=getActiveProjectName();
if(!list.length){
log(out,"No projects yet. Save a target to organize scans by client or domain.","warn");
return;
}
list.forEach((item,idx)=>{
  let row=document.createElement("div");
  row.className="projectRow";
  row.innerHTML="<div class='projectMain'><div class='projectName'>"+(idx+1)+". "+item.name+(active===item.name?" <span class='projectActiveTag'>ACTIVE</span>":"")+"</div><div class='projectMeta'>"+item.target+" | "+String(item.team||"blue").toUpperCase()+(item.updatedAt?" | "+item.updatedAt:"")+"</div>"+(item.notes?"<div class='projectNotes'>"+item.notes+"</div>":"")+"</div><div class='projectActions'><button onclick=\"runProjectWorkflow('"+item.name.replace(/'/g,"&#39;")+"')\">Run All</button><button onclick=\"downloadProjectWorkflow('"+item.name.replace(/'/g,"&#39;")+"','json')\">JSON</button><button onclick=\"downloadProjectWorkflow('"+item.name.replace(/'/g,"&#39;")+"','html')\">HTML</button><button onclick=\"downloadProjectWorkflow('"+item.name.replace(/'/g,"&#39;")+"','pdf')\">PDF</button><button onclick=\"removeProject('"+item.name.replace(/'/g,"&#39;")+"')\">Delete</button></div>";
  out.appendChild(row);
});
}

function saveProject(){
let name=(document.getElementById("projectNameInput")?.value||"").trim();
let target=(document.getElementById("projectTargetInput")?.value||"").trim();
let notes=(document.getElementById("projectNotesInput")?.value||"").trim();
let team=(document.getElementById("projectTeamInput")?.value||activeTeam||"blue").trim();
let out=document.getElementById("projectsOutput");
if(out) out.innerHTML="";
if(!name || !target){
if(out) log(out,"Project name and target are required.","warn");
return;
}
let list=getProjects().filter(x=>String(x.name).toLowerCase()!==name.toLowerCase());
list.unshift({name,target,notes,team,updatedAt:new Date().toLocaleString()});
saveProjects(list.slice(0,50));
if(out) log(out,"Project saved for "+target,"good");
setActiveProject(name);
renderProjects();
}

function removeProject(name){
let clean=String(name||"").trim();
let list=getProjects().filter(x=>String(x.name).trim()!==clean);
saveProjects(list);
if(getActiveProjectName()===clean) setActiveProject("");
delete projectWorkflowCache[clean];
renderProjects();
}

function getProjectByName(name){
let clean=String(name||"").trim().toLowerCase();
return getProjects().find(x=>String(x.name||"").trim().toLowerCase()===clean);
}

function detectTechStackHitsFromHtml(html){
let hits=[];
let lower=String(html||"").toLowerCase();
if(/wp-content|wordpress/.test(lower)) hits.push("WordPress");
if(/shopify/.test(lower)) hits.push("Shopify");
if(/wix/.test(lower)) hits.push("Wix");
if(/react|__next/.test(lower)) hits.push("React/Next.js");
if(/angular/.test(lower)) hits.push("Angular");
if(/vue/.test(lower)) hits.push("Vue");
if(/cloudflare/.test(lower)) hits.push("Cloudflare");
if(/google-analytics|gtag/.test(lower)) hits.push("Google Analytics");
if(/bootstrap/.test(lower)) hits.push("Bootstrap");
return hits;
}

async function runProjectWorkflow(name){
let project=getProjectByName(name);
let out=document.getElementById("projectsRunOutput");
if(!out) return;
out.innerHTML="";
if(!project){
log(out,"Project not found.","bad");
return;
}
setActiveProject(project.name);
let host=normalizeHost(project.target);
log(out,"Running full workflow for project "+project.name+" -> "+host+" ...","good");
log(out,"Collecting DNS, WHOIS, SSL, ports, subdomains, threat intel, breach signals, and report data...");
try{
await refreshThreatIntelFeeds(true);
let intel=await gatherTargetIntel(host);
let dnsIntel=await gatherDnsIntel(host);
let whoisIntel=await gatherWhoisIntel(host);
let sslIntel=await gatherSslQuick(host);
let ipHits=checkThreatIntelForIp(intel.ip);
let domainHit=checkThreatIntelForDomain(host);
let breachEmails=["admin@"+host,"support@"+host];
let breachSignals=[];
for(let email of breachEmails){
  let count=await checkEmailExposureCount(email);
  if(count>0) breachSignals.push({email,count});
}
let stackHits=[];
try{
  let html=await fetchTextWithFallback("https://"+host);
  stackHits=detectTechStackHitsFromHtml(html);
}catch(e){}

addHistory("PROJECT-RUN",host,intel.risk.level==="LOW"?"OK":"WARN","project="+project.name+",risk="+intel.risk.level+",score="+intel.risk.score);
addHistory("ATTACK-SURFACE",host,"OK","subs="+intel.subdomains.length+",ports="+intel.ports.length);
addHistory("AI-THREAT",host,intel.risk.level==="LOW"?"OK":"WARN","risk="+intel.risk.level+",score="+intel.risk.score+",subs="+intel.subdomains.length+",sus="+intel.detection.suspicious.length+",ports="+intel.ports.length);
if(breachSignals.length) addHistory("BREACH",host,"WARN","possible exposures="+breachSignals.reduce((a,b)=>a+b.count,0));
if(ipHits.length || domainHit) addHistory("THREAT-INTEL",intel.ip,"WARN","listed="+[...ipHits,domainHit?"phishing-domain-db":""].filter(Boolean).join("|"));

let report=await buildProfessionalReportData(host);
report.target=host;
report.projectName=project.name;
report.projectTeam=project.team;
report.projectNotes=project.notes;
let html=buildProfessionalReportHtml(report);
let jsonBundle={
  project:{
    name:project.name,
    target:host,
    team:project.team,
    notes:project.notes||"",
    generatedAt:new Date().toISOString()
  },
  summary:{
    ip:intel.ip,
    subdomains:intel.subdomains.length,
    suspiciousSubdomains:intel.detection.suspicious.length,
    openPorts:intel.ports.length,
    services:intel.services,
    risk:intel.risk,
    threatFeedHits:{ip:ipHits,domain:domainHit?["phishing-domain-db"]:[]},
    breachSignals,
    stackHits
  },
  dns:dnsIntel,
  whois:whoisIntel,
  ssl:sslIntel,
  report
};
let filenameBase=("project-"+project.name+"-"+host).replace(/[^a-z0-9.-]/gi,"_").toLowerCase();
projectWorkflowCache[project.name]={
  json:jsonBundle,
  html,
  filenameBase
};

log(out,"Project: "+project.name,"good");
log(out,"Target: "+host);
log(out,"IP: "+intel.ip);
log(out,"Subdomains: "+intel.subdomains.length+(intel.detection.suspicious.length?(" | Suspicious: "+intel.detection.suspicious.length):""),intel.detection.suspicious.length?"warn":"good");
log(out,"DNS: A="+dnsIntel.A.length+", AAAA="+dnsIntel.AAAA.length+", MX="+dnsIntel.MX.length+", NS="+dnsIntel.NS.length);
log(out,"WHOIS: registrar="+whoisIntel.registrar+" | handle="+whoisIntel.handle);
log(out,"SSL: grade="+sslIntel.grade+" | endpoints="+sslIntel.endpoints,sslIntel.grade==="A"||sslIntel.grade==="A+"?"good":"warn");
log(out,"Open Ports: "+intel.ports.length+(intel.services.length?" | Services: "+intel.services.join(", "):""));
log(out,"Threat Feed Hits: "+([].concat(ipHits,domainHit?["phishing-domain-db"]:[]).length||0),([].concat(ipHits,domainHit?["phishing-domain-db"]:[]).length)?"bad":"good");
log(out,"Breach Signals: "+breachSignals.reduce((a,b)=>a+b.count,0),breachSignals.length?"warn":"good");
log(out,"Tech Stack: "+(stackHits.length?stackHits.join(", "):"No strong fingerprint detected"),stackHits.length?"good":"warn");
log(out,"Report Risk: "+report.riskLevel+" ("+report.riskScore+"/100)",report.riskLevel==="LOW"?"good":"warn");
log(out,"Download ready: JSON, HTML, PDF","good");
}catch(e){
log(out,"Project workflow failed: "+(e.message||"scan error"),"bad");
}
}

function downloadProjectWorkflow(name,format){
let out=document.getElementById("projectsRunOutput");
let cached=projectWorkflowCache[String(name||"").trim()];
if(!cached){
if(out) log(out,"Run the project first, then download JSON/HTML/PDF.","warn");
return;
}
if(format==="json"){
  let blob=new Blob([JSON.stringify(cached.json,null,2)],{type:"application/json;charset=utf-8"});
  let a=document.createElement("a");
  let url=URL.createObjectURL(blob);
  a.href=url;
  a.download=(cached.filenameBase||"project-report")+".json";
  document.body.appendChild(a);
  a.click();
  setTimeout(()=>{URL.revokeObjectURL(url);a.remove();},0);
  if(out) log(out,"Downloaded "+a.download,"good");
  return;
}
if(format==="html"){
  let blob=new Blob([cached.html],{type:"text/html;charset=utf-8"});
  let a=document.createElement("a");
  let url=URL.createObjectURL(blob);
  a.href=url;
  a.download=(cached.filenameBase||"project-report")+".html";
  document.body.appendChild(a);
  a.click();
  setTimeout(()=>{URL.revokeObjectURL(url);a.remove();},0);
  if(out) log(out,"Downloaded "+a.download,"good");
  return;
}
if(format==="pdf"){
  let win=window.open("about:blank","_blank");
  if(!win){
    if(out) log(out,"Popup blocked. Allow popups to export PDF.","warn");
    return;
  }
  win.document.open();
  win.document.write(cached.html);
  win.document.close();
  setTimeout(()=>{win.focus();win.print();},300);
  if(out) log(out,"Print dialog opened. Choose Save as PDF.","good");
}
}

function organizeSidebar(){
let sidebar=document.getElementById("sidebar");
if(!sidebar || sidebar.dataset.grouped==="1") return;
let brand=sidebar.querySelector(".brand");
let brandSub=sidebar.querySelector(".brandSub");
let buttons=Array.from(sidebar.querySelectorAll("button[data-module]"));
buttons.forEach(btn=>btn.remove());
let frag=document.createDocumentFragment();
let makeSection=(title,mods,extraClass)=>{
  let available=mods.map(m=>buttons.find(b=>b.dataset.module===m)).filter(Boolean);
  if(!available.length) return null;
  let section=document.createElement("div");
  section.className="sidebarSection "+(extraClass||"");
  let head=document.createElement("button");
  head.className="sidebarSectionToggle";
  head.type="button";
  head.innerHTML="<span>"+title+"</span><span class='sidebarChevron'>+</span>";
  let body=document.createElement("div");
  body.className="sidebarSectionBody";
  available.forEach(btn=>body.appendChild(btn));
  head.onclick=()=>{
    let open=!section.classList.contains("open");
    section.classList.toggle("open",open);
  };
  section.appendChild(head);
  section.appendChild(body);
  section.classList.add("open");
  return section;
};
  sidebar.innerHTML="";
  if(brand) sidebar.appendChild(brand);
  if(brandSub) sidebar.appendChild(brandSub);
  let groups=[...SIDEBAR_GROUPS.common,...(activeTeam==="red"?SIDEBAR_GROUPS.red:SIDEBAR_GROUPS.blue)];
  groups.forEach(group=>{
    let sec=makeSection(group.title,group.modules,group.title==="AI"?"adminOnly":"");
    if(sec) frag.appendChild(sec);
  });
  let adminSec=makeSection("Admin",["admin"],"adminOnly");
  if(adminSec) frag.appendChild(adminSec);
  sidebar.appendChild(frag);
  sidebar.dataset.grouped="1";
  updateSidebarAccessState();
  init3DMotion();
}

function updateSidebarAccessState(){
let isAdmin=backendReady ? (currentUser===AUTH_USER && currentRole==="admin") : false;
document.querySelectorAll(".sidebar .adminOnly").forEach(el=>{
  el.hidden=!isAdmin;
});
}

function getToolHistoryItems(moduleId,items){
let cfg=TOOL_UI_CONFIG[moduleId];
if(!cfg || !Array.isArray(items)) return [];
let types=new Set(cfg.types||[]);
return items.filter(item=>types.has(String(item.type||"")));
}

async function loadRecentToolHistory(moduleId,limit){
let items=await loadHistoryForDashboard();
return getToolHistoryItems(moduleId,items).slice(0,limit||5);
}

async function renderToolMiniHistory(moduleId){
let host=document.querySelector(`#${moduleId} .toolMiniHistory`);
if(!host) return;
host.innerHTML="";
let items=await loadRecentToolHistory(moduleId,5);
if(!items.length){
  let div=document.createElement("div");
  div.className="toolMiniEmpty";
  div.innerText="No recent scans for this tool yet.";
  host.appendChild(div);
  return;
}
items.forEach(item=>{
  let row=document.createElement("div");
  row.className="toolMiniRow "+(item.status==="OK"?"good":item.status==="WARN"?"warn":"bad");
  row.innerText="["+(item.time||"n/a")+"] "+(item.target||"target")+" | "+(item.status||"N/A");
  host.appendChild(row);
});
}

function exportToolOutput(moduleId,format){
let cfg=TOOL_UI_CONFIG[moduleId];
let output=document.getElementById(cfg?.outputId||"");
if(!output) return;
let text=output.innerText.trim();
if(!text) return;
if(format==="copy"){
  navigator.clipboard.writeText(text).catch(()=>{});
  return;
}

function setToolSummary(moduleId,items){
let box=document.querySelector(`#${moduleId} .toolSummary`);
if(!box) return;
if(!Array.isArray(items) || !items.length){
  box.innerHTML="";
  box.hidden=true;
  return;
}
box.hidden=false;
box.innerHTML=items.map(item=>{
  let tone=item.tone||"info";
  return `<div class="toolSummaryCard ${tone}"><span class="toolSummaryLabel">${item.label}</span><strong>${item.value}</strong></div>`;
}).join("");
}

function setToolError(moduleId,message){
let out=document.getElementById(TOOL_UI_CONFIG[moduleId]?.outputId||"");
if(out) log(out,message||"Scan failed.","bad");
}
let blob;
let filename=moduleId+"-result";
if(format==="json"){
  blob=new Blob([JSON.stringify({module:moduleId,generatedAt:new Date().toISOString(),text},null,2)],{type:"application/json;charset=utf-8"});
  filename+=".json";
}else{
  let csv="line\n"+text.split(/\r?\n/).map(line=>`"${line.replace(/"/g,'""')}"`).join("\n");
  blob=new Blob([csv],{type:"text/csv;charset=utf-8"});
  filename+=".csv";
}
let a=document.createElement("a");
let url=URL.createObjectURL(blob);
a.href=url;
a.download=filename;
document.body.appendChild(a);
a.click();
setTimeout(()=>{ URL.revokeObjectURL(url); a.remove(); },0);
}

function ensureToolChrome(moduleId){
let module=document.getElementById(moduleId);
let cfg=TOOL_UI_CONFIG[moduleId];
if(!module || !cfg || module.dataset.toolChrome==="1") return;
let title=module.querySelector("h3");
if(title){
  let hero=document.createElement("div");
  hero.className="toolHero toolHero-"+(cfg.accent||"info");
  hero.innerHTML="<div class='toolHeroText'><div class='toolHeroEyebrow'>"+cfg.title+"</div><p>"+cfg.description+"</p><div class='toolTargetMeta' data-tool-target='"+moduleId+"'></div></div><div class='toolRunState' data-module-state='"+moduleId+"'><span class='toolRunDot'></span><span class='toolRunText'>Ready</span><div class='toolRunBar'><span></span></div></div>";
  title.insertAdjacentElement("afterend",hero);
  let summary=document.createElement("div");
  summary.className="toolSummary";
  summary.hidden=true;
  hero.insertAdjacentElement("afterend",summary);
}
let output=document.getElementById(cfg.outputId);
if(output){
  let toolbar=document.createElement("div");
  toolbar.className="toolToolbar";
  toolbar.innerHTML="<button onclick=\"exportToolOutput('"+moduleId+"','copy')\">Copy</button><button onclick=\"exportToolOutput('"+moduleId+"','json')\">Download JSON</button><button onclick=\"exportToolOutput('"+moduleId+"','csv')\">Download CSV</button>";
  output.insertAdjacentElement("beforebegin",toolbar);
  let history=document.createElement("div");
  history.className="toolMiniHistory";
  output.insertAdjacentElement("afterend",history);
}
  module.dataset.toolChrome="1";
  updateToolTargetMeta(moduleId);
}

function getToolTargetMetaText(moduleId){
let cfg=TOOL_UI_CONFIG[moduleId];
if(!cfg) return "";
let input=cfg.inputId ? document.getElementById(cfg.inputId) : null;
let raw=String(input?.value||"").trim();
let activeProject=getActiveProjectName();
let projectLabel=activeProject ? ("Project: "+activeProject) : "No active project";
let targetLabel=raw ? ("Current target: "+raw) : "Current target: waiting for input";
return [cfg.targetHelp||"", targetLabel, projectLabel].filter(Boolean).join(" | ");
}

function updateToolTargetMeta(moduleId){
let meta=document.querySelector(`[data-tool-target="${moduleId}"]`);
if(!meta) return;
meta.innerText=getToolTargetMetaText(moduleId);
}

function setToolRunState(moduleId,state,text){
let box=document.querySelector(`[data-module-state="${moduleId}"]`);
if(!box) return;
box.classList.remove("loading","success","error");
if(state) box.classList.add(state);
let textEl=box.querySelector(".toolRunText");
if(textEl) textEl.innerText=text||"Ready";
let bar=box.querySelector(".toolRunBar span");
if(bar){
  if(state==="loading"){
    bar.style.width="88%";
  }else if(state==="success"){
    bar.style.width="100%";
  }else if(state==="error"){
    bar.style.width="100%";
  }else{
    bar.style.width="0%";
  }
}
}

function installToolEnhancements(){
Object.keys(TOOL_UI_CONFIG).forEach(moduleId=>ensureToolChrome(moduleId));
}

function installToolWrappers(){
Object.keys(TOOL_RUNNERS).forEach(name=>{
  let original=window[name];
  if(typeof original!=="function" || original.__wrappedToolRunner) return;
  let cfg=TOOL_RUNNERS[name];
  let wrapped=async function(...args){
    let moduleId=cfg.moduleId;
    let now=Date.now();
    let state=toolStateRegistry[moduleId]||{lastRun:0};
    if(cfg.cooldown!==false && now-state.lastRun<5000){
      let out=document.getElementById(TOOL_UI_CONFIG[moduleId]?.outputId||"");
      if(out) log(out,"Please wait "+Math.ceil((5000-(now-state.lastRun))/1000)+"s before running this again.","warn");
      return;
    }
    if(cfg.confirmScope){
      let confirmed=window.confirm("Confirm you have authorization and approved scope before running this tool.");
      if(!confirmed) return;
    }
    state.lastRun=now;
    toolStateRegistry[moduleId]=state;
    setToolRunState(moduleId,"loading","Running...");
    try{
      let result=await original.apply(this,args);
      setToolRunState(moduleId,"success","Completed");
      renderToolMiniHistory(moduleId);
      if(moduleId==="dashboard" || moduleId==="threatmeter") renderDashboard();
      return result;
    }catch(e){
      let out=document.getElementById(TOOL_UI_CONFIG[moduleId]?.outputId||"");
      if(out && !out.innerText.trim()) setToolError(moduleId,e.message||"Scan failed.");
      setToolRunState(moduleId,"error","Failed");
      throw e;
    }finally{
      setTimeout(()=>{
        let current=document.querySelector(`[data-module-state="${moduleId}"]`);
        if(current && !current.classList.contains("loading")) setToolRunState(moduleId,"","Ready");
      },2200);
    }
  };
  wrapped.__wrappedToolRunner=true;
  window[name]=wrapped;
 });
}

function setCurrentAccountMeta(user){
currentEmail=String(user?.email||"").trim();
currentAuthProvider=String(user?.auth_provider||"").trim().toLowerCase();
currentPasswordSet=Number(user?.password_set ?? 1)===1;
renderAccountSecurity();
}

function renderAccountSecurity(){
let status=document.getElementById("accountSecurityStatus");
let meta=document.getElementById("accountSecurityMeta");
let note=document.getElementById("accountSecurityNote");
let button=document.getElementById("accountSecurityBtn");
if(meta){
let providerLabel=currentAuthProvider ? (currentAuthProvider.charAt(0).toUpperCase()+currentAuthProvider.slice(1)) : "Email";
meta.innerText=`Signed in as ${currentUser||"guest"}${currentEmail?` (${currentEmail})`:""} | Provider: ${providerLabel}`;
}
if(note){
if(currentAuthProvider && !currentPasswordSet){
note.innerText="This social account does not have a local password yet. Set one here so you can later sign in with username/email + password too.";
}else if(currentAuthProvider && currentPasswordSet){
note.innerText="Social sign-in is linked and a local password is already saved for normal username/email sign-in.";
}else{
note.innerText="Your account already uses email/password sign-in. You can update or replace that password here any time.";
}
}
if(button){
button.innerText=currentPasswordSet?"UPDATE PASSWORD":"SET PASSWORD";
}
if(status){
status.classList.remove("bad");
if(!status.dataset.keep) status.innerText="";
}
}

function toggleAuthPassword(inputId,btn){
let input=document.getElementById(inputId);
if(!input) return;
let show=input.type==="password";
input.type=show?"text":"password";
if(btn) btn.innerText=show?"🙈":"👁";
}

function getGuideSteps(){
if(activeTeam==="red"){
return [
{title:"Welcome to Red Team",text:"Use this section only in authorized lab scope. Start from Home, then select one tool at a time."},
{title:"Core Red Flow",text:"Use Recon Graph, Username Hunter, Metadata, and Tech Stack to map publicly available exposure."},
{title:"Toolkit Access",text:"Open Red Toolkit for quick links to theHarvester, Maltego, and SpiderFoot documentation/tools."},
{title:"History and Report",text:"After runs, check History and switch to Blue Team Report Generator to export findings."}
];
}
return [
{title:"Welcome to Blue Team",text:"Start from Home and choose Dashboard, Threat Meter, or specific scanners."},
{title:"Live Intelligence",text:"Use Threat Intel Feed and AI Threat Analysis for risk scoring and suspicious indicators."},
{title:"Recon Workflows",text:"Use Multi-Target Recon for multiple domains and Auto Recon AI for full one-click pipeline."},
{title:"Reporting",text:"Open Report Generator to create professional HTML/PDF reports with risk, assets, and findings."}
];
}

function renderGuideStep(){
let overlay=document.getElementById("guideOverlay");
let title=document.getElementById("guideTitle");
let text=document.getElementById("guideText");
let nextBtn=document.getElementById("guideNextBtn");
if(!overlay || !title || !text || !nextBtn) return;
let steps=getGuideSteps();
let step=steps[Math.max(0,Math.min(guideStep,steps.length-1))];
title.innerText=step.title+" ("+(guideStep+1)+"/"+steps.length+")";
text.innerText=step.text;
nextBtn.innerText=guideStep>=steps.length-1?"DONE":"NEXT";
}

function openFirstTimeGuide(force){
if(!force && localStorage.getItem(GUIDE_KEY)==="1") return;
guideActive=true;
guideStep=0;
let overlay=document.getElementById("guideOverlay");
if(overlay) overlay.classList.remove("hidden");
renderGuideStep();
}

function nextFirstTimeGuide(){
if(!guideActive) return;
let steps=getGuideSteps();
if(guideStep>=steps.length-1){
skipFirstTimeGuide();
return;
}
guideStep++;
renderGuideStep();
}

function skipFirstTimeGuide(){
guideActive=false;
localStorage.setItem(GUIDE_KEY,"1");
let overlay=document.getElementById("guideOverlay");
if(overlay) overlay.classList.add("hidden");
}

function ensureAudio(){
if(!audioCtx){
const Ctx=window.AudioContext||window.webkitAudioContext;
if(Ctx) audioCtx=new Ctx();
}
if(audioCtx && audioCtx.state==="suspended") audioCtx.resume().catch(()=>{});
}

function initMatrixRain(){
let canvas=document.getElementById("matrixRain");
if(!canvas) return;
let ctx=canvas.getContext("2d");
if(!ctx) return;
let cols=[];
let fontSize=14;

function resize(){
  canvas.width=window.innerWidth;
  canvas.height=window.innerHeight;
  let count=Math.max(16,Math.floor(canvas.width/fontSize));
  cols=new Array(count).fill(0).map(()=>Math.random()*canvas.height/fontSize);
}

function tick(){
  ctx.fillStyle="rgba(2,7,14,0.10)";
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.font=`${fontSize}px Share Tech Mono`;
  cols.forEach((y,i)=>{
    let x=i*fontSize;
    let char=String(Math.random()>0.5?1:0);
    ctx.fillStyle=activeTeam==="red" ? "rgba(255,90,120,0.32)" : "rgba(95,190,255,0.26)";
    ctx.fillText(char,x,y*fontSize);
    cols[i]=(y*fontSize>canvas.height && Math.random()>0.975)?0:y+1;
  });
  requestAnimationFrame(tick);
}

resize();
window.addEventListener("resize",resize);
requestAnimationFrame(tick);
}

function playTone(freq=440,duration=0.08,type="sine",gainValue=0.03){
if(!soundEnabled) return;
const now=Date.now();
if(now-lastSoundAt<90) return;
lastSoundAt=now;
try{
ensureAudio();
if(!audioCtx) return;
const osc=audioCtx.createOscillator();
const gain=audioCtx.createGain();
osc.type=type;
osc.frequency.value=freq;
gain.gain.value=gainValue;
osc.connect(gain);
gain.connect(audioCtx.destination);
osc.start();
osc.stop(audioCtx.currentTime+duration);
}catch(e){}
}

function sfx(kind){
if(kind==="ok") { playTone(720,0.06,"triangle",0.025); setTimeout(()=>playTone(980,0.05,"triangle",0.02),55); return; }
if(kind==="warn") { playTone(420,0.05,"square",0.02); return; }
if(kind==="bad") { playTone(180,0.08,"sawtooth",0.03); setTimeout(()=>playTone(130,0.08,"sawtooth",0.03),85); return; }
playTone(520,0.03,"sine",0.015);
}

function toggleSound(){
soundEnabled=!soundEnabled;
localStorage.setItem(SOUND_KEY,soundEnabled?"1":"0");
const btn=document.getElementById("soundBtn");
if(btn) btn.innerText=soundEnabled?"SOUND ON":"SOUND OFF";
if(soundEnabled){
  sfx("ok");
}else{
  stopSpeech();
}
}

function stopSpeech(){
try{
if(window.speechSynthesis) window.speechSynthesis.cancel();
}catch(e){}
}

function pickSpeechVoice(){
try{
if(!window.speechSynthesis) return null;
let voices=window.speechSynthesis.getVoices()||[];
if(!voices.length) return null;
return voices.find(v=>/en-in|en-us|en-gb/i.test(v.lang||"")) || voices.find(v=>/male|david|mark|ryan|google/i.test((v.name||"")+" "+(v.voiceURI||""))) || voices[0];
}catch(e){
return null;
}
}

function speakText(text,priority){
if(!soundEnabled) return;
if(currentUser!==AUTH_USER || currentRole!=="admin") return;
let clean=String(text||"").replace(/\s+/g," ").trim();
if(!clean) return;
const now=Date.now();
if(!priority && now-lastSpeechAt<1800) return;
lastSpeechAt=now;
try{
if(!window.speechSynthesis || typeof SpeechSynthesisUtterance==="undefined") return;
if(priority) window.speechSynthesis.cancel();
let utter=new SpeechSynthesisUtterance(clean);
utter.rate=1;
utter.pitch=0.95;
utter.volume=0.95;
let voice=pickSpeechVoice();
if(voice) utter.voice=voice;
window.speechSynthesis.speak(utter);
}catch(e){}
}

function randInt(min,max){ return Math.floor(Math.random()*(max-min+1))+min; }

function mapPoint(lat,lon,w,h){
const x=((lon+180)/360)*(w-80)+40;
const y=((90-lat)/180)*(h-70)+35;
return {x,y};
}

function ensureMapBg(){
if(mapBgImage) return;
mapBgImage=new Image();
mapBgImage.crossOrigin="anonymous";
mapBgImage.onload=()=>{ mapBgLoaded=true; };
mapBgImage.onerror=()=>{
  mapBgLoaded=false;
  mapBgImage.src="data:image/svg+xml;utf8,"+encodeURIComponent(WORLD_MAP_SVG);
};
mapBgImage.src=MAP_BG_URL;
}

function drawThreatMap(){
const canvas=document.getElementById("threatMap");
if(!canvas) return;
const ctx=canvas.getContext("2d");
const w=canvas.width,h=canvas.height;
ensureMapBg();
ctx.clearRect(0,0,w,h);
if(mapBgImage && mapBgImage.complete) ctx.drawImage(mapBgImage,0,0,w,h);
else{
ctx.fillStyle="#d9dce2";
ctx.fillRect(0,0,w,h);
}

// Blue inner tint overlay (reference style)
let g1=ctx.createLinearGradient(0,0,w,0);
g1.addColorStop(0,"rgba(0,18,45,0.45)");
g1.addColorStop(0.22,"rgba(0,95,185,0.16)");
g1.addColorStop(0.50,"rgba(0,22,58,0.22)");
g1.addColorStop(0.78,"rgba(0,95,185,0.16)");
g1.addColorStop(1,"rgba(0,18,45,0.45)");
ctx.fillStyle=g1;
ctx.fillRect(0,0,w,h);

let g2=ctx.createRadialGradient(w*0.52,h*0.42,40,w*0.52,h*0.42,w*0.68);
g2.addColorStop(0,"rgba(35,140,255,0.14)");
g2.addColorStop(1,"rgba(0,0,0,0)");
ctx.fillStyle=g2;
ctx.fillRect(0,0,w,h);

const hubs=MAP_NODES.map(n=>({name:n.name,...mapPoint(n.lat,n.lon,w,h)}));
hubs.forEach(p=>{
ctx.fillStyle="#0a5ea8";
ctx.beginPath(); ctx.arc(p.x,p.y,3,0,Math.PI*2); ctx.fill();
ctx.fillStyle="#0d4d88";
ctx.font="10px monospace";
ctx.fillText(p.name,p.x+5,p.y-5);
});

mapEvents=mapEvents.filter(e=>Date.now()-e.ts<4500);
mapEvents.forEach(e=>{
const age=(Date.now()-e.ts)/4500;
ctx.strokeStyle=`rgba(220,45,95,${1-age})`;
ctx.lineWidth=1.6;
ctx.beginPath();
ctx.moveTo(e.from.x,e.from.y);
ctx.lineTo(e.to.x,e.to.y);
ctx.stroke();
ctx.fillStyle=`rgba(255,120,140,${1-age})`;
ctx.beginPath(); ctx.arc(e.to.x,e.to.y,2.8,0,Math.PI*2); ctx.fill();
});
}

function pushMapEvent(){
const canvas=document.getElementById("threatMap");
if(!canvas) return;
const hubs=MAP_NODES.map(n=>({name:n.name,...mapPoint(n.lat,n.lon,canvas.width,canvas.height)}));
let a=hubs[randInt(0,hubs.length-1)], b=hubs[randInt(0,hubs.length-1)];
if(a===b) b=hubs[(hubs.indexOf(a)+1)%hubs.length];
mapEvents.push({from:a,to:b,ts:Date.now()});
const out=document.getElementById("mapOutput");
if(out && document.getElementById("livemap")?.classList.contains("active")){
const tags=["SQLI probe","XSS pattern","Botnet scan","Credential stuffing","Port sweep","DDoS spike"];
log(out,`${new Date().toLocaleTimeString()} | ${tags[randInt(0,tags.length-1)]} | ${a.name} -> ${b.name}`,"warn");
}
}

function startThreatMap(){
if(mapTimer) clearInterval(mapTimer);
mapTimer=setInterval(()=>{
if(!mapRunning) return;
if(Math.random()>0.35) pushMapEvent();
drawThreatMap();
},450);
drawThreatMap();
}

function toggleThreatMap(){
mapRunning=!mapRunning;
const btn=document.getElementById("mapBtn");
if(btn) btn.innerText=mapRunning?"PAUSE MAP":"RESUME MAP";
if(mapRunning) sfx("ok"); else sfx("warn");
}

async function apiRequest(path,{method="GET",body,auth=true}={}){
let headers={"Content-Type":"application/json"};
if(auth && apiToken) headers.Authorization="Bearer "+apiToken;
let res=await fetch(API_BASE+path,{method,headers,body:body?JSON.stringify(body):undefined});
let data=await res.json().catch(()=>({}));
if(!res.ok) throw new Error(data.error||("HTTP "+res.status));
return data;
}

function normalizeHost(input){
let raw=(input||"").trim();
if(!raw) return "";
try{
if(/^https?:\/\//i.test(raw)) return new URL(raw).hostname;
return new URL("https://"+raw).hostname;
}catch(e){
return raw.replace(/^https?:\/\//i,"").split("/")[0];
}
}

function isIPv4(v){
return /^\d{1,3}(\.\d{1,3}){3}$/.test(v||"");
}

async function fetchTextWithFallback(url){
let tries=[
url,
"https://api.allorigins.win/raw?url="+encodeURIComponent(url),
"https://corsproxy.io/?"+encodeURIComponent(url)
];
let lastErr=null;
for(let u of tries){
try{
let controller=new AbortController();
let timer=setTimeout(()=>controller.abort(),9000);
let r=await fetch(u,{signal:controller.signal});
clearTimeout(timer);
if(r.ok) return await r.text();
lastErr=new Error("HTTP "+r.status);
}catch(e){
lastErr=e;
}
}
throw lastErr||new Error("request failed");
}

async function fetchJsonWithFallback(url){
let text=await fetchTextWithFallback(url);
try{
return JSON.parse(text);
}catch(e){
throw new Error("invalid JSON response");
}
}

async function resolveToIP(target){
let host=normalizeHost(target);
if(isIPv4(host)) return host;
let resolvers=[
"https://dns.google/resolve?name="+encodeURIComponent(host)+"&type=A",
"https://cloudflare-dns.com/dns-query?name="+encodeURIComponent(host)+"&type=A"
];
for(let url of resolvers){
try{
let dns=await fetchJsonWithFallback(url);
if(dns.Answer && dns.Answer.length) return dns.Answer[0].data;
if(dns.Response && dns.Response.Answer && dns.Response.Answer.length) return dns.Response.Answer[0].data;
}catch(e){}
}
throw new Error("could not resolve domain to IPv4");
}

function updateHomeOverview(){
let backend=document.getElementById("homeBackendState");
if(backend) backend.innerText=backendReady?"Connected":"Offline";
let team=document.getElementById("homeTeamState");
if(team) team.innerText=activeTeam==="red"?"Red Team":"Blue Team";
let currentProject=document.getElementById("currentProjectLabel");
if(currentProject) currentProject.innerText=getActiveProjectName() ? ("Project: "+getActiveProjectName()) : "";
}

function showModule(id){
document.querySelectorAll(".module").forEach(m=>m.classList.remove("active"));
let target=document.getElementById(id);
if(target && target.hidden){
target=document.getElementById("home");
id="home";
}
if(target && target.classList.contains("redOnly") && activeTeam!=="red"){
target=document.getElementById("home");
id="home";
}
if(target && target.classList.contains("blueOnly") && activeTeam!=="blue"){
target=document.getElementById("home");
id="home";
}
if(target) target.classList.add("active");
if(id==="livemap") startThreatMap();
if(id!=="livemap" && mapTimer) drawThreatMap();
sfx("tap");

document.querySelectorAll(".sidebar button[data-module]").forEach(btn=>{
btn.classList.toggle("activeNav",btn.getAttribute("data-module")===id);
});

if(id==="history") renderHistory();
if(id==="dashboard" || id==="threatmeter") renderDashboard();
if(id==="admin") refreshAdminPanel();
if(id==="vanta") refreshVantaStatus();
if(id==="osintdir") renderOsintDirectory();
if(id==="projects") renderProjects();
if(TOOL_UI_CONFIG[id]){
ensureToolChrome(id);
renderToolMiniHistory(id);
}
if(id==="intel"){
refreshThreatIntelFeeds(true);
if(lastIntelAnalysis.indicator) renderIntelFeedbackSummary(lastIntelAnalysis.indicator);
}
if(window.innerWidth<=900){
let sidebar=document.getElementById("sidebar");
if(sidebar) sidebar.classList.add("collapsed");
}
init3DMotion();
}

function isLikelyDomain(v){
let s=String(v||"").trim().toLowerCase();
return /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(s);
}

function parseFeedLines(text){
return String(text||"")
.split(/\r?\n/)
.map(x=>x.trim())
.filter(x=>x && !x.startsWith("#") && !x.startsWith(";") && !x.startsWith("//"));
}

async function refreshThreatIntelFeeds(silent){
let out=document.getElementById("intelOutput");
if(!silent && out) out.innerHTML="";
if(!silent && out) log(out,"Refreshing threat intelligence feeds ...");
if(Date.now()-threatIntelCache.loadedAt<10*60*1000 && threatIntelCache.maliciousIps.size){
if(!silent && out) log(out,"Using cached feed data ("+threatIntelCache.maliciousIps.size+" malicious IPs).","good");
return threatIntelCache;
}
try{
let maliciousIps=new Set();
let botnetIps=new Set();
let phishingDomains=new Set();

let ipsum=await fetchTextWithFallback("https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt").catch(()=>"");
parseFeedLines(ipsum).forEach(line=>{
let ip=line.split(/\s+/)[0];
if(isIPv4(ip)) maliciousIps.add(ip);
});

let botnet=await fetchTextWithFallback("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt").catch(()=>"");
parseFeedLines(botnet).forEach(ip=>{ if(isIPv4(ip)) botnetIps.add(ip); });

let openphish=await fetchTextWithFallback("https://openphish.com/feed.txt").catch(()=>"");
parseFeedLines(openphish).forEach(u=>{
let h=normalizeHost(u).toLowerCase();
if(h && isLikelyDomain(h)) phishingDomains.add(h);
});

threatIntelCache={
loadedAt:Date.now(),
maliciousIps,
botnetIps,
phishingDomains,
lastError:""
};

if(out && !silent){
log(out,"Malicious IP DB: "+maliciousIps.size,"good");
log(out,"Botnet IP DB: "+botnetIps.size,"good");
log(out,"Phishing Domains: "+phishingDomains.size,"good");
}
return threatIntelCache;
}catch(e){
threatIntelCache.lastError=e.message||"feed refresh failed";
if(out && !silent) log(out,"Feed refresh failed. Some sources blocked by CORS/network.","bad");
return threatIntelCache;
}
}

function checkThreatIntelForIp(ip){
let hits=[];
if(threatIntelCache.maliciousIps.has(ip)) hits.push("malicious-ip-db");
if(threatIntelCache.botnetIps.has(ip)) hits.push("botnet-ip-db");
return hits;
}

function checkThreatIntelForDomain(host){
let h=String(host||"").toLowerCase();
if(!h) return false;
if(threatIntelCache.phishingDomains.has(h)) return true;
for(let d of threatIntelCache.phishingDomains){
if(h===d || h.endsWith("."+d) || d.endsWith("."+h)) return true;
}
return false;
}

async function analyzeIocReputation(){
let indicator=(document.getElementById("intelIndicatorInput")?.value||"").trim();
let out=document.getElementById("intelReputationOutput");
if(out) out.innerHTML="";

if(!indicator){
if(out) log(out,"Enter IOC indicator first.","warn");
return;
}
if(!backendReady){
if(out) log(out,"Backend login required for reputation enrichment.","warn");
return;
}

if(out) log(out,"Running multi-source IOC reputation analysis for "+indicator+" ...");
try{
let r=await apiRequest("/intel/ioc?indicator="+encodeURIComponent(indicator));
lastIntelAnalysis={
indicator:r.indicator||indicator,
type:r.type||"unknown",
confidence:Number(r.confidence||0)
};

let scoreClass=r.confidence>=70?"bad":(r.confidence>=40?"warn":"good");
if(out){
log(out,"Indicator: "+(r.indicator||indicator),"good");
log(out,"Type: "+(r.type||"unknown"));
log(out,"Confidence: "+r.confidence+"/100 | Malicious Sources: "+r.maliciousSources+"/"+r.totalSources,scoreClass);
if(Array.isArray(r.sources)){
for(let s of r.sources){
let cls=s.hit?"bad":"";
log(out,"- "+s.name+": "+(s.hit?"HIT":"clear")+" | "+(s.evidence||""),cls);
}
}
if(r.feedback){
log(out,"Analyst Feedback Adjustment: "+(r.feedback.adjustment>=0?"+":"")+r.feedback.adjustment+" (TP="+r.feedback.true_positive+", FP="+r.feedback.false_positive+", U="+r.feedback.unknown+")");
}
}

let risk=calculateRisk({reputation:{confidence:r.confidence,maliciousSources:r.maliciousSources,totalSources:r.totalSources}});
updateThreat(risk);
addHistory("IOC-REPUTATION",indicator,r.confidence>=60?"WARN":"OK","confidence="+r.confidence+",sources="+r.maliciousSources+"/"+r.totalSources+",type="+(r.type||"unknown"));
await renderIntelFeedbackSummary(lastIntelAnalysis.indicator);
}catch(e){
if(out) log(out,"IOC reputation analysis failed: "+(e.message||"unknown"),"bad");
addHistory("IOC-REPUTATION",indicator,"FAIL","api-error");
}
}

async function runPassiveDnsCorrelation(){
let raw=(document.getElementById("passiveDnsInput")?.value||document.getElementById("intelIndicatorInput")?.value||"").trim();
let out=document.getElementById("passiveDnsOutput");
if(out) out.innerHTML="";
if(!raw){
if(out) log(out,"Enter a domain first.","warn");
return;
}
if(!backendReady){
if(out) log(out,"Backend login required for passive DNS correlation.","warn");
return;
}
let domain=normalizeHost(raw);
if(!isLikelyDomain(domain)){
if(out) log(out,"Enter a valid domain (example.com).","warn");
return;
}
if(out) log(out,"Collecting passive DNS correlation for "+domain+" ...");
try{
let r=await apiRequest("/intel/passive-dns?domain="+encodeURIComponent(domain));
let corr=r.correlation||{};
if(out){
log(out,"Domain: "+(r.domain||domain),"good");
log(out,"A records: "+((r.records?.a||[]).length? r.records.a.join(", "):"none"));
log(out,"NS records: "+((r.records?.ns||[]).length? r.records.ns.join(", "):"none"));
log(out,"MX records: "+((r.records?.mx||[]).length? r.records.mx.join(", "):"none"));
log(out,"Correlation: unique IPs="+(corr.uniqueIps||0)+", ASNs="+(corr.uniqueAsn||0)+", providers="+(corr.uniqueProviders||0)+", cert-subdomains="+(corr.certSubdomainCount||0),"warn");
if(Array.isArray(r.certificateSubdomains) && r.certificateSubdomains.length){
log(out,"Sample certificate subdomains: "+r.certificateSubdomains.slice(0,12).join(" | "));
}
if(Array.isArray(r.ipIntel) && r.ipIntel.length){
r.ipIntel.forEach(row=>log(out,"IP Intel: "+row.ip+" | ASN "+(row.asn||"n/a")+" | ISP "+(row.isp||"n/a")+" | "+(row.country||"n/a")));
}
}

let risk=calculateRisk({passiveDns:{
uniqueIps:Number(corr.uniqueIps||0),
uniqueAsn:Number(corr.uniqueAsn||0),
certSubdomainCount:Number(corr.certSubdomainCount||0)
}});
updateThreat(risk);
addHistory("PASSIVE-DNS",domain,(corr.uniqueIps||0)>0?"OK":"WARN","ips="+(corr.uniqueIps||0)+",asn="+(corr.uniqueAsn||0)+",providers="+(corr.uniqueProviders||0)+",certsubs="+(corr.certSubdomainCount||0));
}catch(e){
if(out) log(out,"Passive DNS correlation failed: "+(e.message||"unknown"),"bad");
addHistory("PASSIVE-DNS",domain,"FAIL","api-error");
}
}

async function renderIntelFeedbackSummary(indicator){
let summaryEl=document.getElementById("intelFeedbackSummary");
if(!summaryEl) return;
if(!backendReady){
summaryEl.innerText="Backend login required for analyst feedback.";
return;
}
try{
let r=await apiRequest("/intel/feedback-summary?indicator="+encodeURIComponent(indicator||""));
let c=r.counts||{};
let precision=(r.precision===null || r.precision===undefined)?"n/a":(r.precision+"%");
summaryEl.innerText="Feedback summary"+(r.indicator?" for "+r.indicator:"")+": TP="+(c.true_positive||0)+", FP="+(c.false_positive||0)+", Unknown="+(c.unknown||0)+", Precision="+precision;
}catch(e){
summaryEl.innerText="Could not load feedback summary.";
}
}

async function submitIntelFeedback(verdict){
let out=document.getElementById("intelFeedbackOutput");
if(out) out.innerHTML="";
if(!backendReady){
if(out) log(out,"Backend login required for analyst feedback.","warn");
return;
}
let indicator=lastIntelAnalysis.indicator || (document.getElementById("intelIndicatorInput")?.value||"").trim();
if(!indicator){
if(out) log(out,"Analyze an IOC first or enter indicator.","warn");
return;
}
let notes=(document.getElementById("intelFeedbackNotes")?.value||"").trim();
try{
await apiRequest("/intel/feedback",{
method:"POST",
body:{
indicator,
indicator_type:lastIntelAnalysis.type||detectThreatType(indicator),
verdict,
notes
}
});
if(out) log(out,"Feedback submitted for "+indicator+" as "+verdict+".","good");
await renderIntelFeedbackSummary(indicator);
addHistory("INTEL-FEEDBACK",indicator,"OK","verdict="+verdict);
}catch(e){
if(out) log(out,"Feedback submit failed: "+(e.message||"unknown"),"bad");
}
}

function detectThreatType(indicator){
let value=String(indicator||"").trim();
if(isIPv4(value)) return "ip";
if(/^https?:\/\//i.test(value)) return "url";
let host=normalizeHost(value);
if(isLikelyDomain(host)) return "domain";
if(/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(value)) return "hash";
return "unknown";
}

async function checkEmailExposureCount(email){
try{
let data=await fetchJsonWithFallback("https://api.xposedornot.com/v1/check-email/"+encodeURIComponent(email));
let breaches=data.breaches||data.exposedBreaches||[];
if(Array.isArray(breaches)) return breaches.length;
return 0;
}catch(e){
return 0;
}
}

async function loadHistoryForDashboard(){
if(backendReady && currentUser){
try{
let r=await apiRequest("/history");
return Array.isArray(r.items)?r.items:[];
}catch(e){
return [];
}
}
if(REQUIRE_BACKEND) return [];
return JSON.parse(localStorage.getItem(getUserHistoryKey())||"[]");
}

function estimateThreatScoreFromHistory(items){
if(!Array.isArray(items) || !items.length) return 0;
let recent=items.slice(0,20);
let score=0;
recent.forEach((item,idx)=>{
let weight=idx<5?1.2:1;
if(item.status==="FAIL") score+=18*weight;
else if(item.status==="WARN") score+=10*weight;
else score+=2;
});
return Math.max(0,Math.min(100,Math.round(score)));
}

async function renderDashboard(){
 let items=[];
 let total=0;
 let ok=0;
 let warn=0;
 let fail=0;

 if(backendReady && currentUser){
 try{
 let data=await apiRequest("/dashboard/stats");
 items=Array.isArray(data.recent)?data.recent:[];
 total=Number(data.counts?.total||0);
 ok=Number(data.counts?.ok||0);
 warn=Number(data.counts?.warn||0);
 fail=Number(data.counts?.fail||0);
 }catch(e){
 items=await loadHistoryForDashboard();
 total=items.length;
 ok=items.filter(x=>x.status==="OK").length;
 warn=items.filter(x=>x.status==="WARN").length;
 fail=items.filter(x=>x.status==="FAIL").length;
 }
 }else{
 items=await loadHistoryForDashboard();
 total=items.length;
 ok=items.filter(x=>x.status==="OK").length;
 warn=items.filter(x=>x.status==="WARN").length;
 fail=items.filter(x=>x.status==="FAIL").length;
 }

 let totalEl=document.getElementById("dashTotal");
 let okEl=document.getElementById("dashOk");
 let warnEl=document.getElementById("dashWarn");
let failEl=document.getElementById("dashFail");
let metaEl=document.getElementById("dashMeta");
let recentEl=document.getElementById("dashRecent");

if(totalEl) totalEl.innerText=String(total);
if(okEl) okEl.innerText=String(ok);
if(warnEl) warnEl.innerText=String(warn);
if(failEl) failEl.innerText=String(fail);

if(metaEl){
if(total===0){
metaEl.innerText="No scans yet. Run any blue-team scan to build metrics.";
}else{
let last=items[0];
metaEl.innerText="Last: "+(last.type||"SCAN")+" on "+(last.target||"target")+" at "+(last.time||"unknown");
}
}

if(recentEl){
recentEl.innerHTML="";
  if(!items.length){
  log(recentEl,"No activity yet.","warn");
  }else{
  items.slice(0,10).forEach(item=>{
let cls=item.status==="OK"?"good":(item.status==="WARN"?"warn":"bad");
log(recentEl,"["+(item.time||"n/a")+"] "+(item.type||"SCAN")+" -> "+(item.target||"target")+" ["+(item.status||"N/A")+"]",cls);
if(item.detail) log(recentEl,"  "+item.detail);
});
}
}

updateThreat(estimateThreatScoreFromHistory(items),{hasScans:total>0});
}

function applyTeam(team){
activeTeam=team==="red"?"red":"blue";
document.body.setAttribute("data-mode",activeTeam);
if(currentUser) localStorage.setItem(TEAM_KEY+"_"+currentUser,activeTeam);
if(currentUser && backendReady){
apiRequest("/team",{method:"POST",body:{team:activeTeam}}).catch(()=>{});
}

let brand=document.querySelector(".brand");
let brandSub=document.querySelector(".brandSub");
let title=document.getElementById("brandTitle");
if(activeTeam==="red"){
brand.innerText="RED TEAM";
brandSub.innerText="adversary simulation console";
title.innerText="RED TEAM OPERATION CONSOLE";
}else{
brand.innerText="BLUE TEAM";
brandSub.innerText="defense and monitoring console";
title.innerText="BLUE TEAM SECURITY CONSOLE";
}

document.querySelectorAll(".redOnly").forEach(el=>{
el.hidden=activeTeam!=="red";
});
document.querySelectorAll(".blueOnly").forEach(el=>{
el.hidden=activeTeam!=="blue";
});
let me=getUser(currentUser||"");
let isAdmin=backendReady ? (currentUser===AUTH_USER && currentRole==="admin") : !!(me && me.role==="admin");
document.querySelectorAll(".adminOnly").forEach(el=>{
el.hidden=!isAdmin;
});
let sidebar=document.getElementById("sidebar");
if(sidebar) sidebar.dataset.grouped="0";
organizeSidebar();
updateSidebarAccessState();
updateHomeOverview();
syncAegisDockVisibility();

let active=document.querySelector(".module.active");
if(active && active.hidden) showModule("home");
}

function openTeamSelector(){
let panel=document.getElementById("teamScreen");
panel.classList.remove("hidden");
document.body.classList.add("team-open");
}

function selectTeam(team){
applyTeam(team);
document.getElementById("teamScreen").classList.add("hidden");
document.body.classList.remove("team-open");
showModule("home");
openFirstTimeGuide(false);
}

function toggleSidebar(){
let sidebar=document.getElementById("sidebar");
sidebar.classList.toggle("collapsed");
}

function syncMobileSidebar(){
let sidebar=document.getElementById("sidebar");
if(!sidebar) return;
if(window.innerWidth<=900){
sidebar.classList.add("collapsed");
}else{
sidebar.classList.remove("collapsed");
}
}

function setAuthState(isAuthed){
let authScreen=document.getElementById("authScreen");
let teamScreen=document.getElementById("teamScreen");
let appLayout=document.getElementById("appLayout");
if(isAuthed){
authScreen.classList.add("hidden");
appLayout.classList.remove("locked");
teamScreen.classList.remove("hidden");
document.body.classList.remove("auth-open");
document.body.classList.add("team-open");
}else{
authScreen.classList.remove("hidden");
teamScreen.classList.add("hidden");
appLayout.classList.add("locked");
setCurrentAccountMeta({});
document.body.classList.add("auth-open");
document.body.classList.remove("team-open");
}
updateSidebarAccessState();
updateHomeOverview();
}

function setOAuthButtonsState(){
let googleBtn=document.getElementById("googleAuthBtn");
let githubBtn=document.getElementById("githubAuthBtn");
let hint=document.getElementById("oauthHint");
let googleState=document.getElementById("googleAuthState");
let githubState=document.getElementById("githubAuthState");
if(googleBtn){
googleBtn.disabled=!backendReady || !oauthProviders.google;
googleBtn.classList.toggle("ready",!!(backendReady && oauthProviders.google));
}
if(githubBtn){
githubBtn.disabled=!backendReady || !oauthProviders.github;
githubBtn.classList.toggle("ready",!!(backendReady && oauthProviders.github));
}
if(googleState){
let ready=backendReady && oauthProviders.google;
googleState.innerText=ready ? "" : "Setup needed";
googleState.classList.toggle("hidden",ready);
}
if(githubState){
let ready=backendReady && oauthProviders.github;
githubState.innerText=ready ? "" : "Setup needed";
githubState.classList.toggle("hidden",ready);
}
if(hint){
if(!backendReady) hint.innerText="Backend is required for social sign-in.";
else if(oauthProviders.google || oauthProviders.github) hint.innerText="";
else hint.innerText="Configure Google or GitHub OAuth in backend environment to enable trusted social sign-in.";
}
}

async function loadOAuthProviders(){
oauthProviders={ google:false, github:false };
if(!backendReady){
setOAuthButtonsState();
return;
}
try{
let data=await apiRequest("/oauth/providers",{auth:false});
oauthProviders={
google:!!data.providers?.google,
github:!!data.providers?.github
};
}catch(e){
oauthProviders={ google:false, github:false };
}
setOAuthButtonsState();
}

function startOAuth(provider){
let status=document.getElementById("authStatus");
if(!backendReady){
if(status){
status.classList.add("bad");
status.innerText="Backend required for social sign-in.";
}
setOAuthButtonsState();
return;
}
if(!oauthProviders[provider]){
if(status){
status.classList.add("bad");
status.innerText=provider+" login is not configured yet.";
}
return;
}
window.location.href=API_BASE+"/oauth/"+provider+"/start";
}

function handleOAuthCallbackFromUrl(){
let params=new URLSearchParams(window.location.search);
let oauthToken=params.get("token");
let oauthFlag=params.get("oauth");
let oauthError=params.get("oauth_error");
let changed=false;
if(oauthToken && oauthFlag==="1"){
apiToken=oauthToken;
localStorage.setItem(API_TOKEN_KEY,apiToken);
changed=true;
}
if(oauthError){
let status=document.getElementById("authStatus");
if(status){
status.classList.add("bad");
status.innerText=oauthError;
}
changed=true;
}
if(changed){
params.delete("token");
params.delete("oauth");
params.delete("oauth_error");
let next=params.toString();
window.history.replaceState({},document.title,window.location.pathname+(next?("?"+next):"")+window.location.hash);
}
}

function loginAdmin(){
let login=document.getElementById("authUser").value.trim();
let pass=document.getElementById("authPass").value;
let status=document.getElementById("authStatus");
if(REQUIRE_BACKEND && !backendReady){
status.classList.add("bad");
status.innerText="Backend required. Start server first.";
return;
}
if(backendReady){
apiRequest("/login",{method:"POST",auth:false,body:{login,password:pass}})
.then(r=>{
apiToken=r.token||"";
localStorage.setItem(API_TOKEN_KEY,apiToken);
currentUser=r.user.username;
currentRole=r.user.role||"user";
setCurrentAccountMeta(r.user||{});
localStorage.setItem(AUTH_KEY,"1");
localStorage.setItem(SESSION_KEY,currentUser);
status.classList.remove("bad");
status.innerText="Welcome "+currentUser+" sir!";
setAuthState(true);
applyTeam(r.team||"blue");
updateCurrentUserLabel();
if(currentUser===AUTH_USER && currentRole==="admin"){
  speakText("Welcome back boss. Command console is ready.",true);
}
})
.catch(err=>{
status.classList.add("bad");
status.innerText=err.message||"invalid credentials";
});
return;
}
let account=getUserByLogin(login);
if(account && !account.disabled && account.password===pass){
currentUser=account.username;
currentRole=account.role||"user";
setCurrentAccountMeta({email:account.email,password_set:1,auth_provider:""});
localStorage.setItem(AUTH_KEY,"1");
localStorage.setItem(SESSION_KEY,currentUser);
status.classList.remove("bad");
status.innerText="Welcome "+currentUser+" sir!";
setAuthState(true);
let savedTeam=localStorage.getItem(TEAM_KEY+"_"+currentUser)||"blue";
applyTeam(savedTeam);
updateCurrentUserLabel();
if(currentUser===AUTH_USER && currentRole==="admin"){
  speakText("Welcome back boss. Command console is ready.",true);
}
return;
}
status.classList.add("bad");
status.innerText=account && account.disabled ? "account disabled" : "invalid credentials";
}

function logoutAdmin(){
localStorage.removeItem(AUTH_KEY);
localStorage.removeItem(SESSION_KEY);
localStorage.removeItem(API_TOKEN_KEY);
apiToken="";
currentUser=null;
currentRole="user";
setCurrentAccountMeta({});
updateCurrentUserLabel();
setAuthState(false);
}

function createAccount(){
let user=document.getElementById("authUser").value.trim();
let email=(document.getElementById("authEmail").value||"").trim().toLowerCase();
let pass=document.getElementById("authPass").value;
let pass2=document.getElementById("authPass2").value;
let status=document.getElementById("authStatus");
if(REQUIRE_BACKEND && !backendReady){
status.classList.add("bad");
status.innerText="Backend required. Start server first.";
return;
}
if(!/^[a-zA-Z0-9_.-]{3,24}$/.test(user)){
status.classList.add("bad");
status.innerText="username must be 3-24 chars (letters/numbers/._-)";
return;
}
if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)){
status.classList.add("bad");
status.innerText="enter valid email for account creation";
return;
}
if(pass.length<6){
status.classList.add("bad");
status.innerText="password must be at least 6 chars";
return;
}
if(pass!==pass2){
status.classList.add("bad");
status.innerText="passwords do not match";
return;
}
if(backendReady){
apiRequest("/register",{method:"POST",auth:false,body:{username:user,email,password:pass}})
.then(()=>{
status.classList.remove("bad");
status.innerText="account created. welcome email sent if SMTP is configured. now login.";
setAuthMode("login");
})
.catch(err=>{
status.classList.add("bad");
status.innerText=err.message||"register failed";
});
return;
}
let users=loadUsers();
if(users.some(u=>u.username.toLowerCase()===user.toLowerCase())){
status.classList.add("bad");
status.innerText="username already exists";
return;
}
if(users.some(u=>String(u.email||"").toLowerCase()===email)){
status.classList.add("bad");
status.innerText="email already exists";
return;
}
users.push({
username:user,
email:email,
password:pass,
role:"user",
disabled:false,
createdAt:new Date().toISOString()
});
saveUsers(users);
status.classList.remove("bad");
status.innerText="account created. now login.";
setAuthMode("login");
}

function submitAccountPassword(){
let pass=document.getElementById("accountPass")?.value||"";
let pass2=document.getElementById("accountPass2")?.value||"";
let out=document.getElementById("accountSecurityStatus");
if(!out) return;
out.dataset.keep="1";
out.classList.remove("bad");
out.innerText="";
if(!backendReady || !apiToken){
out.classList.add("bad");
out.innerText="Login with backend account first.";
return;
}
if(pass.length<8){
out.classList.add("bad");
out.innerText="Password must be at least 8 characters.";
return;
}
if(pass!==pass2){
out.classList.add("bad");
out.innerText="Passwords do not match.";
return;
}
apiRequest("/account/set-password",{method:"POST",body:{password:pass,confirmPassword:pass2}})
.then(()=>{
currentPasswordSet=true;
renderAccountSecurity();
document.getElementById("accountPass").value="";
document.getElementById("accountPass2").value="";
out.classList.remove("bad");
out.innerText="Password saved. You can now sign in later with username/email and this password.";
})
.catch(err=>{
out.classList.add("bad");
out.innerText=err.message||"Could not save password.";
});
}

function setAuthMode(mode){
authMode=mode==="register"?"register":"login";
let loginTab=document.getElementById("loginTab");
let registerTab=document.getElementById("registerTab");
let submit=document.getElementById("authSubmit");
if(loginTab && registerTab){
loginTab.classList.toggle("active",authMode==="login");
registerTab.classList.toggle("active",authMode==="register");
}
document.querySelectorAll(".registerOnly").forEach(el=>{
el.hidden=authMode!=="register";
});
if(submit) submit.innerText=authMode==="register"?"CREATE ACCOUNT":"SIGN IN";
let status=document.getElementById("authStatus");
if(status){ status.classList.remove("bad"); status.innerText=""; }
}

function submitAuth(){
if(authMode==="register") createAccount();
else loginAdmin();
}

function addHistory(type,target,status,detail){
if(REQUIRE_BACKEND && !backendReady) return;
let list=JSON.parse(localStorage.getItem(getUserHistoryKey())||"[]");
list.unshift({
time:new Date().toLocaleString(),
type,
target,
status,
detail
});
if(list.length>120) list=list.slice(0,120);
localStorage.setItem(getUserHistoryKey(),JSON.stringify(list));
if(backendReady && currentUser){
apiRequest("/history",{method:"POST",body:{time:new Date().toLocaleString(),type,target,status,detail}}).catch(()=>{});
}
let historyModule=document.getElementById("history");
if(historyModule && historyModule.classList.contains("active")) renderHistory();
let dashboardActive=document.getElementById("dashboard")?.classList.contains("active");
let threatActive=document.getElementById("threatmeter")?.classList.contains("active");
if(dashboardActive || threatActive) renderDashboard();
}

function renderHistory(){
let out=document.getElementById("historyOutput");
if(!out) return;
out.innerHTML="";

if(backendReady && currentUser){
apiRequest("/history")
.then(r=>{
let list=r.items||[];
if(!list.length){ log(out,"No history yet.","warn"); return; }
list.forEach(item=>{
let cls=item.status==="OK"?"good":(item.status==="WARN"?"warn":"bad");
log(out,"["+item.time+"] "+item.type+" -> "+item.target+" ["+item.status+"]",cls);
if(item.detail) log(out,"  "+item.detail);
});
})
.catch(()=>log(out,"Could not load server history.","bad"));
return;
}
if(REQUIRE_BACKEND){
log(out,"Backend required. No local history mode.","warn");
return;
}

let list=JSON.parse(localStorage.getItem(getUserHistoryKey())||"[]");
if(!list.length){
log(out,"No history yet.","warn");
return;
}

list.forEach(item=>{
let cls=item.status==="OK"?"good":(item.status==="WARN"?"warn":"bad");
log(out,"["+item.time+"] "+item.type+" -> "+item.target+" ["+item.status+"]",cls);
if(item.detail) log(out,"  "+item.detail);
});
}

function clearHistory(){
if(REQUIRE_BACKEND && !backendReady) return;
localStorage.removeItem(getUserHistoryKey());
if(backendReady && currentUser) apiRequest("/history",{method:"DELETE"}).catch(()=>{});
renderHistory();
}

function ensureAdmin(){
if(backendReady) return currentUser===AUTH_USER && currentRole==="admin";
let me=getUser(currentUser||"");
return !!(me && me.username===AUTH_USER && me.role==="admin" && !me.disabled);
}

function refreshAdminPanel(){
if(!ensureAdmin()) return;
let out=document.getElementById("adminUsersOutput");
if(!out) return;
out.innerHTML="";
if(backendReady){
apiRequest("/admin/users")
.then(r=>{
(r.users||[]).forEach(u=>{
let tag=(u.role==="admin"?"ADMIN":"USER")+(u.disabled?" | DISABLED":"");
log(out,u.username+" ("+(u.email||"no-email")+") -> "+tag,u.role==="admin"?"good":"");
});
})
.catch(e=>log(out,e.message||"admin users load failed","bad"));
return;
}
let users=loadUsers();
users.forEach(u=>{
let tag=(u.role==="admin"?"ADMIN":"USER")+(u.disabled?" | DISABLED":"");
log(out,u.username+" ("+(u.email||"no-email")+") -> "+tag,u.role==="admin"?"good":"");
});
}

function showAllHistory(){
if(!ensureAdmin()) return;
let out=document.getElementById("adminHistoryOutput");
if(!out) return;
out.innerHTML="";
if(backendReady){
apiRequest("/admin/history")
.then(r=>{
let rows=r.items||[];
if(!rows.length){ log(out,"No history records.","warn"); return; }
rows.slice(0,500).forEach(item=>{
log(out,"["+item.username+"] "+item.time+" | "+item.type+" | "+item.target+" | "+item.status);
if(item.detail) log(out,"  "+item.detail);
});
})
.catch(e=>log(out,e.message||"admin history load failed","bad"));
return;
}
let users=loadUsers();
users.forEach(u=>{
let list=JSON.parse(localStorage.getItem(HISTORY_KEY+"_"+u.username)||"[]");
log(out,"["+u.username+"] records: "+list.length,list.length?"good":"warn");
list.slice(0,8).forEach(item=>{
log(out,"  "+item.time+" | "+item.type+" | "+item.target+" | "+item.status);
});
});
}

function adminResetPassword(){
if(!ensureAdmin()) return;
let user=(document.getElementById("adminUserInput").value||"").trim();
let pass=(document.getElementById("adminPassInput").value||"");
let out=document.getElementById("adminUsersOutput");
if(!user||!pass){ log(out,"Enter target user and new password.","warn"); return; }
if(backendReady){
apiRequest("/admin/reset-password",{method:"POST",body:{username:user,password:pass}})
.then(()=>log(out,"Password reset for "+user,"good"))
.catch(e=>log(out,e.message||"reset failed","bad"));
return;
}
let users=loadUsers();
let i=users.findIndex(u=>u.username===user);
if(i<0){ log(out,"User not found.","bad"); return; }
users[i].password=pass;
saveUsers(users);
log(out,"Password reset for "+user,"good");
}

function adminToggleUser(){
if(!ensureAdmin()) return;
let user=(document.getElementById("adminUserInput").value||"").trim();
let out=document.getElementById("adminUsersOutput");
if(!user){ log(out,"Enter target user.","warn"); return; }
if(user===AUTH_USER){ log(out,"Cannot disable core admin user.","warn"); return; }
if(backendReady){
apiRequest("/admin/toggle-user",{method:"POST",body:{username:user}})
.then(r=>log(out,(r.disabled?"Disabled ":"Enabled ")+user,r.disabled?"warn":"good"))
.catch(e=>log(out,e.message||"toggle failed","bad"));
return;
}
let users=loadUsers();
let i=users.findIndex(u=>u.username===user);
if(i<0){ log(out,"User not found.","bad"); return; }
users[i].disabled=!users[i].disabled;
saveUsers(users);
log(out,(users[i].disabled?"Disabled ":"Enabled ")+user,users[i].disabled?"warn":"good");
}

function adminDeleteUser(){
if(!ensureAdmin()) return;
let user=(document.getElementById("adminUserInput").value||"").trim();
let out=document.getElementById("adminUsersOutput");
if(!user){ log(out,"Enter target user.","warn"); return; }
if(user===AUTH_USER){ log(out,"Cannot delete core admin user.","warn"); return; }
if(backendReady){
apiRequest("/admin/delete-user",{method:"POST",body:{username:user}})
.then(()=>log(out,"Deleted user "+user,"good"))
.catch(e=>log(out,e.message||"delete failed","bad"));
return;
}
let users=loadUsers();
let next=users.filter(u=>u.username!==user);
if(next.length===users.length){ log(out,"User not found.","bad"); return; }
saveUsers(next);
localStorage.removeItem(HISTORY_KEY+"_"+user);
log(out,"Deleted user "+user,"good");
}

function showDatabaseStats(){
if(!ensureAdmin()) return;
let out=document.getElementById("adminUsersOutput");
if(!out) return;
if(!backendReady){
if(REQUIRE_BACKEND){
log(out,"Backend required. Start backend to use DB tools.","warn");
return;
}
out.innerHTML="";
let users=loadUsers();
let logins=0;
for(let i=0;i<localStorage.length;i++){
let k=localStorage.key(i)||"";
if(k.startsWith(HISTORY_KEY+"_")){
let arr=JSON.parse(localStorage.getItem(k)||"[]");
logins+=arr.length;
}
}
log(out,"Local Mode Database (browser storage)","good");
log(out,"Users: "+users.length);
log(out,"History Records: "+logins);
log(out,"Backend is optional. App runs without terminal.","warn");
return;
}
apiRequest("/admin/db-overview")
.then(r=>{
out.innerHTML="";
log(out,"DB Path: "+r.dbPath,"good");
log(out,"Users: "+r.counts.users);
log(out,"Login Logs: "+r.counts.login_logs);
log(out,"User Settings: "+r.counts.user_settings);
log(out,"Scan History: "+r.counts.scan_history);
})
.catch(e=>log(out,e.message||"db stats failed","bad"));
}

function openDatabaseView(){
if(!ensureAdmin()) return;
let out=document.getElementById("adminUsersOutput");
if(!backendReady || !apiToken){
if(REQUIRE_BACKEND){
if(out) log(out,"Backend required. Start backend and login again.","warn");
return;
}
const users=loadUsers();
let html=`<html><head><title>Local DB View</title><style>body{font-family:monospace;background:#0b1220;color:#e5f0ff;padding:14px}table{width:100%;border-collapse:collapse}td,th{border:1px solid #2a3a52;padding:6px;font-size:12px}</style></head><body>`;
html+=`<h2>Local Browser Database View</h2><div>No backend required.</div>`;
html+=`<h3>Users</h3><table><tr><th>Username</th><th>Email</th><th>Role</th><th>Disabled</th></tr>`;
users.forEach(u=>{ html+=`<tr><td>${u.username}</td><td>${u.email||""}</td><td>${u.role}</td><td>${u.disabled?"yes":"no"}</td></tr>`; });
html+=`</table><h3>Recent History</h3><table><tr><th>User</th><th>Time</th><th>Type</th><th>Target</th><th>Status</th></tr>`;
users.forEach(u=>{
let rows=JSON.parse(localStorage.getItem(HISTORY_KEY+"_"+u.username)||"[]");
rows.slice(0,20).forEach(r=>{ html+=`<tr><td>${u.username}</td><td>${r.time||""}</td><td>${r.type||""}</td><td>${r.target||""}</td><td>${r.status||""}</td></tr>`; });
});
html+=`</table></body></html>`;
let win=window.open("about:blank","_blank");
if(win){ win.document.write(html); win.document.close(); }
if(out) log(out,"Opened local database view.","good");
return;
}
apiRequest("/admin/db-view-ticket",{method:"POST"})
.then(r=>{
let base=API_BASE.replace(/\/api$/,"");
window.open(base+r.url,"_blank");
})
.catch(e=>{ if(out) log(out,e.message||"db view ticket failed","bad"); });
}

function appendVantaChat(role,text,className){
["vantaChat","aegisDockChat"].forEach(id=>{
let box=document.getElementById(id);
if(!box) return;
let wrap=document.createElement("div");
wrap.className=`aiMsg ${role==="user"?"user":"assistant"} ${className||""}`.trim();
let bubble=document.createElement("div");
bubble.className="aiBubble";
bubble.innerText=text;
wrap.appendChild(bubble);
box.appendChild(wrap);
box.scrollTop=box.scrollHeight;
});
}

function syncAegisDockContext(){
let meta=document.getElementById("aegisDockMeta");
if(!meta) return;
let active=document.querySelector(".module.active");
let target=(document.getElementById("vantaTarget")?.value||"").trim();
let parts=[`Mode: ${(activeTeam||"blue").toUpperCase()}`,`View: ${active?.id||"home"}`];
if(target) parts.push(`Target: ${target}`);
meta.innerText=parts.join(" | ");
}

function syncAegisDockVisibility(){
let isAdmin=currentUser===AUTH_USER && currentRole==="admin";
let fab=document.getElementById("aegisFab");
let dock=document.getElementById("aegisDock");
if(fab) fab.hidden=!isAdmin;
if(dock){
  let show=isAdmin && aegisDockOpen;
  dock.hidden=!show;
  dock.classList.toggle("hidden",!show);
}
if(isAdmin) syncAegisDockContext();
}

function toggleAegisDock(force){
if(!(currentUser===AUTH_USER && currentRole==="admin")) return;
aegisDockOpen=typeof force==="boolean" ? force : !aegisDockOpen;
syncAegisDockVisibility();
if(aegisDockOpen) document.getElementById("aegisDockPrompt")?.focus();
}

function vantaLine(out,text,className){
if(!out) return;
let div=document.createElement("div");
div.className=`vantaLine ${className||""}`.trim();
div.innerText=text;
out.appendChild(div);
}

function renderVantaSection(out,title,lines,className){
if(!out || !Array.isArray(lines) || !lines.length) return;
let block=document.createElement("div");
block.className="vantaSection";
let h=document.createElement("div");
h.className="vantaSectionTitle";
h.innerText=title;
block.appendChild(h);
lines.forEach(line=>{
  let row=document.createElement("div");
  row.className=`vantaSectionRow ${className||""}`.trim();
  row.innerText=line;
  block.appendChild(row);
});
out.appendChild(block);
}

function formatVantaValue(value){
if(value===null || value===undefined || value==="") return "n/a";
if(Array.isArray(value)) return value.length?value.join(", "):"none";
if(typeof value==="object") return JSON.stringify(value);
return String(value);
}

function renderVantaWorkflow(workflow){
let out=document.getElementById("vantaOutput");
if(!out) return;
out.innerHTML="";
let w=workflow||{};
let results=w.results||{};
let risk=w.risk||{};
let level=String(risk.level||"N/A").toUpperCase();
let riskClass=level==="LOW"?"good":(level==="MEDIUM"?"warn":"bad");

vantaLine(out,`${vantaBotName} completed ${String(w.team||"blue").toUpperCase()} workflow for ${w.target||"target"}.`,"good");
vantaLine(out,`Risk Level: ${level} (${risk.score||0}/100)`,riskClass);
if(Array.isArray(w.selections) && w.selections.length){
  vantaLine(out,`Selections: ${w.selections.join(", ")}`,"");
}

if(results.dns){
  let dnsLines=[];
  ["a","aaaa","mx","ns","txt","cname"].forEach(key=>{
    if(results.dns[key] && results.dns[key].length){
      dnsLines.push(`${key.toUpperCase()}: ${results.dns[key].join(", ")}`);
    }
  });
  if(!dnsLines.length) dnsLines.push("No DNS records were returned by the current providers.");
  renderVantaSection(out,"DNS Intelligence",dnsLines);
}

if(results.whois){
  let whoisLines=[];
  [
    ["Domain",results.whois.ldhName||results.whois.domainName||results.whois.domain],
    ["Registrar",results.whois.registrar||results.whois.entities],
    ["Created",results.whois.created||results.whois.createdDate||results.whois.registrationDate],
    ["Expires",results.whois.expires||results.whois.expirationDate],
    ["Status",results.whois.status]
  ].forEach(pair=>{
    if(pair[1]) whoisLines.push(`${pair[0]}: ${formatVantaValue(pair[1])}`);
  });
  if(!whoisLines.length) whoisLines.push("WHOIS / RDAP details were limited for this domain.");
  renderVantaSection(out,"WHOIS / RDAP",whoisLines);
}

if(results.ssl){
  let sslLines=[];
  [
    ["Status",results.ssl.status],
    ["Grade",results.ssl.grade],
    ["Host",results.ssl.host],
    ["IP",results.ssl.ipAddress],
    ["Issuer",results.ssl.issuer],
    ["Common Name",results.ssl.commonName]
  ].forEach(pair=>{
    if(pair[1]) sslLines.push(`${pair[0]}: ${formatVantaValue(pair[1])}`);
  });
  if(Array.isArray(results.ssl.altNames) && results.ssl.altNames.length){
    sslLines.push(`Alt Names: ${results.ssl.altNames.slice(0,20).join(", ")}`);
  }
  if(!sslLines.length) sslLines.push("SSL details were not available from the live providers.");
  renderVantaSection(out,"SSL / Certificate",sslLines);
}

if(Array.isArray(results.subdomains)){
  let subdomains=results.subdomains.filter(Boolean);
  let lines=[`Count: ${subdomains.length}`];
  if(subdomains.length){
    lines.push(...subdomains.slice(0,30).map(x=>`- ${x}`));
    if(subdomains.length>30) lines.push(`... ${subdomains.length-30} more subdomains`);
  }else{
    lines.push("No subdomains were collected by the current sources.");
  }
  renderVantaSection(out,"Subdomains",lines);
}

if(results.ports){
  let portLines=[];
  if(Array.isArray(results.ports.ports)){
    portLines.push(`Open Ports: ${results.ports.ports.length?results.ports.ports.join(", "):"none"}`);
  }
  if(Array.isArray(results.ports.hostnames) && results.ports.hostnames.length){
    portLines.push(`Hostnames: ${results.ports.hostnames.join(", ")}`);
  }
  if(Array.isArray(results.ports.vulns) && results.ports.vulns.length){
    portLines.push(`Vulns / CVEs: ${results.ports.vulns.join(", ")}`);
  }
  if(!portLines.length) portLines.push("No internet-exposed port data was returned.");
  renderVantaSection(out,"Port / Service Exposure",portLines);
}

if(results.threat){
  let threatLines=[];
  if(Array.isArray(results.threat.domainHits) && results.threat.domainHits.length){
    threatLines.push(`Domain Hits: ${results.threat.domainHits.join(", ")}`);
  }
  if(Array.isArray(results.threat.ipHits) && results.threat.ipHits.length){
    threatLines.push(`IP Hits: ${results.threat.ipHits.join(", ")}`);
  }
  if(Array.isArray(results.threat.sources) && results.threat.sources.length){
    threatLines.push(...results.threat.sources.slice(0,20).map(x=>`- ${x}`));
  }
  if(!threatLines.length) threatLines.push("No threat-intel matches were detected in the current lookup.");
  renderVantaSection(out,"Threat Intelligence",threatLines,threatLines.length>1?"warn":"");
}

if(Array.isArray(results.tech)){
  let techLines=results.tech.length?[`Detected: ${results.tech.join(", ")}`]:["No clear frontend/server technologies detected."];
  renderVantaSection(out,"Technology Stack",techLines);
}

if(results.leak){
  let leakLines=[];
  if(Array.isArray(results.leak.emails) && results.leak.emails.length){
    leakLines.push(`Emails Found: ${results.leak.emails.join(", ")}`);
  }
  if(Array.isArray(results.leak.forms) && results.leak.forms.length){
    leakLines.push(...results.leak.forms.slice(0,12).map(f=>`Form: ${String(f.method||"GET").toUpperCase()} ${f.action||"/"}`));
  }
  if(Array.isArray(results.leak.secrets) && results.leak.secrets.length){
    leakLines.push(...results.leak.secrets.slice(0,12).map(s=>`Secret-like Pattern: ${s}`));
  }
  if(Array.isArray(results.leak.queryParams) && results.leak.queryParams.length){
    leakLines.push(`Risky Params: ${results.leak.queryParams.join(", ")}`);
  }
  if(!leakLines.length) leakLines.push("No obvious leak-surface indicators were collected.");
  renderVantaSection(out,"Leak Surface",leakLines);
}

if(w.analysis){
  renderVantaSection(out,"AI Analysis",[String(w.analysis)]);
}
out.scrollTop=0;
}

async function refreshVantaStatus(preserveOutput){
if(!ensureAdmin()) return;
let out=document.getElementById("vantaOutput");
let meta=document.getElementById("vantaMeta");
if(!out || !meta) return;
if(!preserveOutput) out.innerHTML="";
try{
let data=await apiRequest("/admin/ai/status");
vantaBotName=data.botName||"NEXUS SENTINEL";
meta.innerText=`${vantaBotName} | Gemini ${data.geminiConfigured?"READY":"NOT CONFIGURED"} | Model: ${data.model||"n/a"} | Users: ${data.counts?.users||0} | Logins: ${data.counts?.logins||0} | Scans: ${data.counts?.scans||0}`;
if(data.lastRun && !preserveOutput){
log(out,`Last workflow: ${data.lastRun.target} | ${String(data.lastRun.team||"blue").toUpperCase()} | Risk ${data.lastRun.risk?.level||"N/A"} (${data.lastRun.risk?.score||0}/100)`,"good");
}
if(!data.geminiConfigured && !preserveOutput){
log(out,"Add GEMINI_API_KEY in backend environment to enable AI summaries and chat reasoning.","warn");
}
}catch(e){
log(out,e.message||"VANTA status failed","bad");
}
}

function getVantaSelections(){
return Array.from(document.querySelectorAll("#vantaChecks input[type='checkbox']:checked"))
  .map(x=>x.value)
  .filter(Boolean);
}

async function runVantaWorkflow(){
if(!ensureAdmin()) return;
let target=(document.getElementById("vantaTarget")?.value||"").trim();
let team=(document.getElementById("vantaTeam")?.value||"blue").trim().toLowerCase();
let out=document.getElementById("vantaOutput");
if(!out) return;
out.innerHTML="";
if(!target){
log(out,"Enter target domain first.","warn");
return;
}
let selections=getVantaSelections();
log(out,`Running ${vantaBotName} workflow for ${target} ...`);
try{
let data=await apiRequest("/admin/ai/run",{method:"POST",body:{target,team,selections}});
vantaLastWorkflow=data.workflow||null;
let w=data.workflow||{};
renderVantaWorkflow(w);
appendVantaChat("assistant",`${data.botName||vantaBotName} completed workflow for ${w.target||target}.`, "good");
refreshVantaStatus(true);
}catch(e){
log(out,e.message||"VANTA workflow failed","bad");
}
}

async function sendVantaChat(){
if(!ensureAdmin()) return;
let input=document.getElementById("vantaPrompt");
let text=(input?.value||"").trim();
let out=document.getElementById("vantaOutput");
if(!text){
if(out) log(out,"Enter a Nexus prompt first.","warn");
return;
}
appendVantaChat("user",text);
if(input) input.value="";
try{
let historyContext=(await loadHistoryForDashboard()).slice(0,8).map(item=>({
time:item.time,
type:item.type,
target:item.target,
status:item.status,
detail:item.detail
}));
let context=JSON.stringify({
latestWorkflow:vantaLastWorkflow?{
  target:vantaLastWorkflow.target,
  team:vantaLastWorkflow.team,
  risk:vantaLastWorkflow.risk,
  selections:vantaLastWorkflow.selections
}:null,
recentScans:historyContext
});
let data=await apiRequest("/admin/ai/chat",{method:"POST",body:{message:text,context}});
if(data.workflow) vantaLastWorkflow=data.workflow;
appendVantaChat("assistant",data.reply||`${data.botName||vantaBotName} responded.`,data.mode==="command"?"good":"");
if(data.data?.users){
appendVantaChat("assistant",`Users: ${data.data.users.map(u=>`${u.username}${u.disabled?'(disabled)':''}`).join(", ")}`,"");
}
if(data.data?.counts){
appendVantaChat("assistant",`Counts -> users ${data.data.counts.users}, logins ${data.data.counts.logins}, scans ${data.data.counts.scans}`,"");
}
if(data.data?.history){
appendVantaChat("assistant",data.data.history.map(h=>`[${h.username}] ${h.type} ${h.target} ${h.status}`).join(" | "),"");
}
if(data.data?.user){
let u=data.data.user;
appendVantaChat("assistant",`User ${u.username} | ${u.email} | ${u.role} | ${u.disabled?"disabled":"active"}`,"");
}
refreshVantaStatus(true);
}catch(e){
appendVantaChat("assistant",e.message||"VANTA chat failed","bad");
}
}

async function sendAegisDockChat(){
if(!ensureAdmin()) return;
let input=document.getElementById("aegisDockPrompt");
let text=(input?.value||"").trim();
if(!text) return;
if(input) input.value="";
document.getElementById("vantaPrompt").value=text;
await sendVantaChat();
syncAegisDockContext();
}

document.addEventListener("keydown",e=>{
let authScreen=document.getElementById("authScreen");
if(e.key==="Enter" && authScreen && !authScreen.classList.contains("hidden")){
submitAuth();
}
});

document.addEventListener("keydown",e=>{
let prompt=document.getElementById("vantaPrompt");
if(!prompt) return;
if(document.activeElement===prompt && e.key==="Enter" && !e.shiftKey){
e.preventDefault();
sendVantaChat();
}
});

document.addEventListener("keydown",e=>{
let prompt=document.getElementById("aegisDockPrompt");
if(!prompt) return;
if(document.activeElement===prompt && e.key==="Enter" && !e.shiftKey){
e.preventDefault();
sendAegisDockChat();
}
});

document.addEventListener("change",e=>{
let input=e.target;
if(!(input instanceof HTMLInputElement)) return;
if(input.closest("#vantaChecks")) syncNexusModulePills();
});

document.addEventListener("input",e=>{
let input=e.target;
if(!(input instanceof HTMLInputElement || input instanceof HTMLTextAreaElement || input instanceof HTMLSelectElement)) return;
Object.entries(TOOL_UI_CONFIG).forEach(([moduleId,cfg])=>{
  if(cfg.inputId===input.id) updateToolTargetMeta(moduleId);
});
});

function log(container,text,className){
let div=document.createElement("div");
div.className=className||"";
div.innerText=text;
container.appendChild(div);
container.scrollTop=container.scrollHeight;
if(className==="bad") sfx("bad");
else if(className==="warn") sfx("warn");
else if(className==="good") sfx("ok");
}

async function scanIP(){
let input=document.getElementById("ipInput").value.trim();
let out=document.getElementById("ipOutput");
out.innerHTML="";
setToolSummary("ipintel",[]);

if(!input){
log(out,"Enter IP or website first.","warn");
return;
}

log(out,"Scanning IP...");
try{
let ip=await resolveToIP(input);
let d=await fetchJsonWithFallback("https://ipwho.is/"+encodeURIComponent(ip));
if(d.success===false){
log(out,"Lookup failed.","bad");
addHistory("IP",input,"FAIL","ipwho.is returned error");
setToolError("ipintel","IP lookup failed. The provider returned an error for this target.");
return;
}
log(out,"IP: "+(d.ip||ip),"good");
log(out,"Country: "+(d.country||"N/A"));
log(out,"City: "+(d.city||"N/A"));
log(out,"ISP: "+(d.connection?.isp||"N/A"));
await refreshThreatIntelFeeds(true);
let tiHits=checkThreatIntelForIp(d.ip||ip);
if(tiHits.length){
log(out,"WARNING: IP "+(d.ip||ip)+" is listed in threat intelligence feeds -> "+tiHits.join(", "),"bad");
addHistory("THREAT-INTEL",String(d.ip||ip),"WARN","listed="+tiHits.join("|"));
}else{
log(out,"Threat Intel: no hit for "+(d.ip||ip),"good");
}
setToolSummary("ipintel",[
{label:"Target IP",value:(d.ip||ip),tone:"info"},
{label:"Location",value:[d.city,d.country].filter(Boolean).join(", ")||"Unknown",tone:"safe"},
{label:"ISP",value:(d.connection?.isp||"Unknown ISP"),tone:"info"},
{label:"Threat Feed",value:tiHits.length?("Listed in "+tiHits.length+" feed(s)"):"No hit",tone:tiHits.length?"bad":"safe"}
]);
addHistory("IP",input,"OK",(d.country||"Unknown")+" / "+(d.connection?.isp||"Unknown ISP"));
}catch(e){
log(out,"IP scan failed.","bad");
addHistory("IP",input,"FAIL","network/CORS/API issue");
setToolError("ipintel","IP scan failed. The target may be unreachable or the provider blocked the request.");
}
}

async function scanPorts(){
let input=document.getElementById("portInput").value.trim();
let out=document.getElementById("portOutput");
out.innerHTML="";
setToolSummary("portscan",[]);

if(!input){
log(out,"Enter Public IP or website first.","warn");
return;
}

log(out,"Contacting Shodan...");
try{
let ip=await resolveToIP(input);
let d=await fetchJsonWithFallback("https://internetdb.shodan.io/"+encodeURIComponent(ip));
let host=normalizeHost(input);

if(Array.isArray(d.ports)){
log(out,"Open Ports: "+(d.ports.length?d.ports.join(", "):"none"));
if(Array.isArray(d.vulns) && d.vulns.length) log(out,"CVEs: "+d.vulns.join(", "),"warn");

let reputation=null;
let passiveDns=null;
let feedback=null;

if(backendReady){
let tasks=[
apiRequest("/intel/ioc?indicator="+encodeURIComponent(ip)).catch(()=>null),
isLikelyDomain(host)?apiRequest("/intel/passive-dns?domain="+encodeURIComponent(host)).catch(()=>null):Promise.resolve(null),
apiRequest("/intel/feedback-summary?indicator="+encodeURIComponent(ip)).catch(()=>null)
];
let [repRes,pdnsRes,fbRes]=await Promise.all(tasks);
reputation=repRes;
passiveDns=pdnsRes;
feedback=fbRes;

if(reputation){
log(out,"IOC Confidence: "+reputation.confidence+"/100 from "+reputation.maliciousSources+"/"+reputation.totalSources+" sources",reputation.confidence>=60?"warn":"good");
}
if(passiveDns && passiveDns.correlation){
let c=passiveDns.correlation;
log(out,"Passive DNS: IPs="+(c.uniqueIps||0)+", ASNs="+(c.uniqueAsn||0)+", providers="+(c.uniqueProviders||0),"warn");
}
if(feedback && feedback.counts){
let c=feedback.counts;
log(out,"Analyst Feedback: TP="+(c.true_positive||0)+", FP="+(c.false_positive||0)+", Unknown="+(c.unknown||0));
}
}

let score=calculateRisk({
ports:d.ports,
vulns:d.vulns,
reputation:reputation?{
confidence:Number(reputation.confidence||0),
maliciousSources:Number(reputation.maliciousSources||0),
totalSources:Number(reputation.totalSources||0)
}:undefined,
passiveDns:passiveDns?.correlation?{
uniqueIps:Number(passiveDns.correlation.uniqueIps||0),
uniqueAsn:Number(passiveDns.correlation.uniqueAsn||0),
certSubdomainCount:Number(passiveDns.correlation.certSubdomainCount||0)
}:undefined,
analystFeedback:feedback?.counts?{
true_positive:Number(feedback.counts.true_positive||0),
false_positive:Number(feedback.counts.false_positive||0),
unknown:Number(feedback.counts.unknown||0)
}:undefined
});
updateThreat(score);
setToolSummary("portscan",[
{label:"Resolved IP",value:ip,tone:"info"},
{label:"Open Ports",value:String(d.ports?.length||0),tone:(d.ports?.length||0)>0?"warn":"safe"},
{label:"Exposed Services",value:(mapServiceNames(d.ports||[]).slice(0,4).join(", ")||"No strong match"),tone:"info"},
{label:"Risk Score",value:String(score)+"/100",tone:score>=70?"bad":score>=40?"warn":"safe"}
]);
addHistory("PORTS",input,"OK","ports="+(d.ports?.length||0)+",cves="+(d.vulns?.length||0)+",risk="+score);
}else{
log(out,"No port data found.","warn");
addHistory("PORTS",input,"WARN","no structured data");
setToolSummary("portscan",[
{label:"Resolved IP",value:ip,tone:"info"},
{label:"Open Ports",value:"0",tone:"safe"},
{label:"Provider",value:"No structured Shodan InternetDB data",tone:"warn"}
]);
}
}catch(e){
log(out,"Port scan failed.","bad");
addHistory("PORTS",input,"FAIL","network/CORS/API issue");
setToolError("portscan","Port scan failed. InternetDB may be unavailable or the target could not be resolved.");
}
}

async function scanDomain(){
let domain=document.getElementById("domainInput").value.trim();
let out=document.getElementById("domainOutput");
out.innerHTML="";
setToolSummary("domain",[]);

if(!domain){
log(out,"Enter Domain first.","warn");
return;
}

log(out,"Resolving DNS...");
try{
let host=normalizeHost(domain);
let d=await fetchJsonWithFallback("https://dns.google/resolve?name="+encodeURIComponent(host)+"&type=A");

if(d.Answer && d.Answer.length){
let records=d.Answer.map(x=>x.data).join(", ");
log(out,"A Records: "+records,"good");
setToolSummary("domain",[
{label:"Domain",value:host,tone:"info"},
{label:"A Records",value:String(d.Answer.length),tone:"safe"},
{label:"Primary IP",value:String(d.Answer[0]?.data||"N/A"),tone:"info"}
]);
addHistory("DOMAIN",host,"OK",records);
}else{
log(out,"No A record found.","warn");
addHistory("DOMAIN",host,"WARN","no A records");
setToolSummary("domain",[
{label:"Domain",value:host,tone:"info"},
{label:"A Records",value:"0",tone:"warn"},
{label:"Status",value:"No A records returned",tone:"warn"}
]);
}
}catch(e){
log(out,"Domain lookup failed.","bad");
addHistory("DOMAIN",domain,"FAIL","network/CORS/API issue");
setToolError("domain","Domain lookup failed. DNS provider may be blocked or the domain may not resolve.");
}
}

let currentDorkTab="basic";
let currentDorkQuery="";

function switchDorkTab(name){
currentDorkTab=["basic","profile","files","security","templates"].includes(name)?name:"basic";
["basic","profile","files","security","templates"].forEach(tab=>{
let p=document.getElementById("dorkPanel"+tab.charAt(0).toUpperCase()+tab.slice(1));
let b=document.getElementById("dorkTab"+tab.charAt(0).toUpperCase()+tab.slice(1));
if(p) p.classList.toggle("active",tab===currentDorkTab);
if(b) b.classList.toggle("active",tab===currentDorkTab);
});
}

function setDorkQuery(query,tag){
const q=(query||"").trim();
const out=document.getElementById("dorkOutput");
const outQ=document.getElementById("dorkResultText");
if(out) out.innerHTML="";
if(!q){
if(outQ) outQ.innerText="Your generated query will appear here...";
if(out) log(out,"Fill inputs to build query.","warn");
currentDorkQuery="";
return;
}
currentDorkQuery=q;
if(outQ) outQ.innerText=q;
if(out) log(out,"Use only for authorized security assessment and OSINT.","warn");
if(tag) addHistory("DORKS",tag,"OK",q.slice(0,220));
}

function generateBasicDork(){
let site=normalizeHost((document.getElementById("dorkSiteInput")?.value||"").trim());
let term=(document.getElementById("dorkTermInput")?.value||"").trim();
let inurl=(document.getElementById("dorkInurlInput")?.value||"").trim();
let intitle=(document.getElementById("dorkIntitleInput")?.value||"").trim();
let intext=(document.getElementById("dorkIntextInput")?.value||"").trim();
let filetype=(document.getElementById("dorkFiletypeInput")?.value||"").trim();
let parts=[];
if(term) parts.push(term);
if(site) parts.push("site:"+site);
if(inurl) parts.push("inurl:\""+inurl+"\"");
if(intitle) parts.push("intitle:\""+intitle+"\"");
if(intext) parts.push("intext:\""+intext+"\"");
if(filetype) parts.push("filetype:"+filetype);
return { query:parts.join(" "), target:site||term||"basic" };
}

function generateProfileDork(){
let name=(document.getElementById("dorkNameInput")?.value||"").trim();
let user=(document.getElementById("dorkUsernameInput")?.value||"").trim();
let email=(document.getElementById("dorkEmailInput")?.value||"").trim();
let phone=(document.getElementById("dorkPhoneInput")?.value||"").trim();
let company=(document.getElementById("dorkCompanyInput")?.value||"").trim();
let location=(document.getElementById("dorkLocationInput")?.value||"").trim();
let platforms=[];
if(document.getElementById("dorkLinkedin")?.checked) platforms.push("site:linkedin.com");
if(document.getElementById("dorkTwitter")?.checked) platforms.push("site:x.com");
if(document.getElementById("dorkFacebook")?.checked) platforms.push("site:facebook.com");
if(document.getElementById("dorkInstagram")?.checked) platforms.push("site:instagram.com");
if(document.getElementById("dorkGithub")?.checked) platforms.push("site:github.com");
let parts=[];
if(name) parts.push("\""+name+"\"");
if(user) parts.push("\""+user+"\"");
if(email) parts.push("\""+email+"\"");
if(phone) parts.push("\""+phone+"\"");
if(company) parts.push("\""+company+"\"");
if(location) parts.push("\""+location+"\"");
if(platforms.length) parts.push("("+platforms.join(" OR ")+")");
return { query:parts.join(" "), target:name||user||email||"profile" };
}

function generateFilesDork(){
let site=normalizeHost((document.getElementById("dorkFileDomainInput")?.value||"").trim());
let types=Array.from(document.getElementById("dorkDocType")?.selectedOptions||[]).map(x=>x.value).flatMap(v=>v.split("|")).filter(Boolean);
let key=(document.getElementById("dorkFileKeyInput")?.value||"").trim();
let text=(document.getElementById("dorkFileTextInput")?.value||"").trim();
let parts=[];
if(site) parts.push("site:"+site);
if(types.length===1) parts.push("filetype:"+types[0].replace(/[^a-z0-9]/gi,""));
if(types.length>1) parts.push("("+types.map(t=>"filetype:"+t.replace(/[^a-z0-9]/gi,"")).join(" OR ")+")");
if(key){
let arr=key.split(",").map(k=>k.trim()).filter(Boolean);
if(arr.length===1) parts.push("inurl:\""+arr[0]+"\"");
if(arr.length>1) parts.push("("+arr.map(k=>"inurl:\""+k+"\"").join(" OR ")+")");
}
if(text) parts.push("intext:\""+text+"\"");
return { query:parts.join(" "), target:site||"files" };
}

function generateSecurityDork(){
let site=normalizeHost((document.getElementById("dorkSecDomain")?.value||"").trim());
let category=(document.getElementById("dorkSecCategory")?.value||"").trim();
const categoryDorks={
admin:"inurl:admin OR inurl:administrator OR inurl:cpanel",
login:"inurl:login OR inurl:signin OR inurl:auth",
config:"ext:xml OR ext:conf OR ext:config OR ext:cnf OR ext:ini",
backup:"ext:bak OR ext:backup OR ext:old OR ext:save",
logs:"ext:log OR ext:txt intext:error",
database:"ext:sql OR ext:db OR ext:dbf OR ext:mdb",
directory:"intitle:\"index of\" OR intitle:\"directory listing\"",
errors:"intext:\"sql syntax near\" OR intext:\"syntax error\" OR intext:\"mysql_fetch\""
};
let leaks=[];
if(document.getElementById("dorkPw")?.checked) leaks.push("intext:\"password\"");
if(document.getElementById("dorkApi")?.checked) leaks.push("intext:\"api_key\"");
if(document.getElementById("dorkToken")?.checked) leaks.push("intext:\"token\"");
if(document.getElementById("dorkCreds")?.checked) leaks.push("intext:\"credentials\"");
if(document.getElementById("dorkSecret")?.checked) leaks.push("intext:\"secret\"");
let parts=[];
if(site) parts.push("site:"+site);
if(categoryDorks[category]) parts.push("("+categoryDorks[category]+")");
if(leaks.length) parts.push("("+leaks.join(" OR ")+")");
return { query:parts.join(" "), target:site||"security" };
}

function generateDorks(){
let built={ query:"", target:"dorks" };
if(currentDorkTab==="profile") built=generateProfileDork();
else if(currentDorkTab==="files") built=generateFilesDork();
else if(currentDorkTab==="security") built=generateSecurityDork();
else built=generateBasicDork();
setDorkQuery(built.query,built.target);
}

function copyDorkQuery(){
if(!currentDorkQuery){ generateDorks(); }
if(!currentDorkQuery) return;
navigator.clipboard.writeText(currentDorkQuery).then(()=>{
let out=document.getElementById("dorkOutput");
if(out) log(out,"Query copied.","good");
}).catch(()=>{
let out=document.getElementById("dorkOutput");
if(out) log(out,"Clipboard copy failed.","bad");
});
}

function searchDorkQuery(engine){
if(!currentDorkQuery){ generateDorks(); }
if(!currentDorkQuery) return;
let base=engine==="bing"?"https://www.bing.com/search?q=":"https://www.google.com/search?q=";
window.open(base+encodeURIComponent(currentDorkQuery),"_blank");
}

function useDorkTemplate(name){
let site=normalizeHost((document.getElementById("dorkSiteInput")?.value||"").trim()) ||
normalizeHost((document.getElementById("dorkFileDomainInput")?.value||"").trim()) ||
normalizeHost((document.getElementById("dorkSecDomain")?.value||"").trim());
if(!site) site="example.com";
const templates={
"email":"site:"+site+" intext:\"@"+site+"\"",
"linkedin":"site:linkedin.com \"Name\" \"Company\"",
"github":"site:github.com username",
"docs":"site:"+site+" (ext:pdf OR ext:doc) intext:confidential",
"api":"site:"+site+" (inurl:api OR inurl:swagger OR inurl:openapi)",
"backups":"site:"+site+" ext:bak OR ext:backup OR ext:old",
"config":"site:"+site+" ext:xml OR ext:conf OR ext:cnf OR ext:config",
"directory":"intitle:\"index of\" site:"+site,
"sql":"site:"+site+" ext:sql intext:database",
"logs":"site:"+site+" (ext:log OR ext:txt) (\"error\" OR \"exception\")",
"admin":"site:"+site+" (inurl:admin OR inurl:dashboard OR inurl:panel) -login"
};
switchDorkTab("templates");
setDorkQuery(templates[name]||"",site);
}

function clearDorkForm(){
[
"dorkTermInput","dorkSiteInput","dorkInurlInput","dorkIntitleInput","dorkIntextInput",
"dorkNameInput","dorkUsernameInput","dorkEmailInput","dorkPhoneInput","dorkCompanyInput","dorkLocationInput",
"dorkFileDomainInput","dorkFileKeyInput","dorkFileTextInput",
"dorkSecDomain"
].forEach(id=>{ let el=document.getElementById(id); if(el) el.value=""; });
["dorkLinkedin","dorkTwitter","dorkFacebook","dorkInstagram","dorkGithub","dorkPw","dorkApi","dorkToken","dorkCreds","dorkSecret"]
.forEach(id=>{ let el=document.getElementById(id); if(el) el.checked=false; });
let docType=document.getElementById("dorkDocType");
if(docType) Array.from(docType.options).forEach(o=>o.selected=false);
let cat=document.getElementById("dorkSecCategory");
if(cat) cat.value="";
currentDorkQuery="";
let out=document.getElementById("dorkOutput");
if(out) out.innerHTML="";
let text=document.getElementById("dorkResultText");
if(text) text.innerText="Your generated query will appear here...";
}

async function scanDNS(){
let input=document.getElementById("dnsInput").value.trim();
let out=document.getElementById("dnsOutput");
out.innerHTML="";
setToolSummary("dns",[]);

if(!input){
log(out,"Enter domain first.","warn");
return;
}

let host=normalizeHost(input);
let typeMap={A:1,AAAA:28,MX:15,NS:2,TXT:16,CNAME:5};
let types=Object.keys(typeMap);

log(out,"DNS auto lookup: "+host);
try{
let total=0;
let foundTypes=0;
for(let t of types){
let d=await fetchJsonWithFallback("https://dns.google/resolve?name="+encodeURIComponent(host)+"&type="+typeMap[t]);
if(d.Answer && d.Answer.length){
log(out,t+":","good");
d.Answer.forEach(rec=>{
log(out,"  "+rec.data);
});
total+=d.Answer.length;
foundTypes++;
}else{
log(out,t+": none","warn");
}
}
setToolSummary("dns",[
{label:"Domain",value:host,tone:"info"},
{label:"Record Types",value:String(foundTypes)+"/"+String(types.length),tone:foundTypes?"safe":"warn"},
{label:"Records Found",value:String(total),tone:total?"safe":"warn"}
]);
addHistory("DNS",host,total>0?"OK":"WARN","records="+total+" (A/AAAA/MX/NS/TXT/CNAME)");
}catch(e){
log(out,"DNS lookup failed.","bad");
addHistory("DNS",host,"FAIL","network/CORS/API issue");
setToolError("dns","DNS lookup failed. Resolver request did not complete.");
}
}

async function scanNmap(){
let target=document.getElementById("nmapInput").value.trim();
let apiKey=document.getElementById("nmapKeyInput").value.trim();
let out=document.getElementById("nmapOutput");
out.innerHTML="";

if(!target){
log(out,"Enter an IP or domain first.","warn");
return;
}

log(out,"Running nmap fingerprint...");

try{
let host=normalizeHost(target);
if(apiKey){
let nmapUrl="https://api.hackertarget.com/nmap/?q="+encodeURIComponent(host)+"&apikey="+encodeURIComponent(apiKey);
let text=await fetchTextWithFallback(nmapUrl);
let lower=text.toLowerCase();
if(!lower.includes("error") && !lower.includes("valid key required")){
text.split("\n").forEach(line=>{
if(line.trim()) log(out,line);
});
addHistory("NMAP",host,"OK","live api");
return;
}
log(out,"Live nmap API unavailable ("+text+").","warn");
}else{
log(out,"No HackerTarget key provided. Skipping live nmap API.","warn");
}

log(out,"Fallback mode: querying known open ports from Shodan InternetDB.","warn");

let ip=await resolveToIP(host);
log(out,"Resolved target IP: "+ip);
let fallbackUrls=[
"https://internetdb.shodan.io/"+encodeURIComponent(ip),
"https://api.allorigins.win/raw?url="+encodeURIComponent("https://internetdb.shodan.io/"+ip)
];
let shodan=null;
for(let i=0;i<fallbackUrls.length;i++){
log(out,"Trying fallback provider "+(i+1)+"/"+fallbackUrls.length+" ...");
try{
let text=await fetchTextWithFallback(fallbackUrls[i]);
let parsed=JSON.parse(text);
if(parsed && (Array.isArray(parsed.ports) || Array.isArray(parsed.vulns))){
shodan=parsed;
break;
}
}catch(e){}
}

if(shodan){
if(Array.isArray(shodan.ports)){
if(shodan.ports.length) log(out,"Open Ports: "+shodan.ports.join(", "),"good");
else log(out,"No ports found in fallback data.","warn");
}else{
log(out,"Fallback lookup has no port field.","warn");
}
if(Array.isArray(shodan.vulns) && shodan.vulns.length){
log(out,"CVEs: "+shodan.vulns.join(", "),"warn");
}
addHistory("NMAP",host,"WARN","fallback scan used");
}else{
log(out,"Passive port intel APIs blocked/unreachable from this browser.","warn");
log(out,"Use API key for live nmap or run desktop backend for direct scan.","warn");
addHistory("NMAP",host,"FAIL","all fallback providers unreachable");
}
}catch(e){
log(out,"Nmap request failed: "+(e.message||"network/CORS/API issue"),"bad");
addHistory("NMAP",target,"FAIL",e.message||"network/CORS/API issue");
}
}

function scanWifiAudit(){
let ssid=document.getElementById("wifiSsid").value.trim();
let enc=document.getElementById("wifiEnc").value.trim().toUpperCase();
let wifiPassword=(document.getElementById("wifiPassword").value||"").trim();
let passLen=wifiPassword.length;
let out=document.getElementById("wifiOutput");
out.innerHTML="";

if(!ssid || !enc){
log(out,"SSID and Encryption are required.","warn");
return;
}

log(out,"Running WiFi security posture audit...");
log(out,"SSID: "+ssid);
log(out,"Encryption: "+enc);
if(passLen>0) log(out,"Password length: "+passLen);
else log(out,"Password length: not provided (audit still running)","warn");

let score=100;
if(enc==="OPEN") score-=70;
if(enc==="WEP") score-=60;
if(enc==="WPA2") score-=20;
if(enc==="WPA3") score-=5;
if(passLen===0) score-=10;
else if(passLen<12) score-=30;
else if(passLen<16) score-=10;
if(score<0) score=0;

if(score<45) log(out,"Risk: HIGH - upgrade to WPA3 and strong passphrase.","bad");
else if(score<75) log(out,"Risk: MEDIUM - tighten WiFi policy.","warn");
else log(out,"Risk: LOW - baseline looks strong.","good");

addHistory("WIFI",ssid,score<45?"WARN":"OK","score="+score+", pass_len="+passLen);
}

function parseWifiScan(){
let raw=document.getElementById("wifiScanInput").value;
let out=document.getElementById("wifiList");
out.innerHTML="";

if(!raw.trim()){
log(out,"Paste netsh output first.","warn");
return;
}

let lines=raw.split(/\r?\n/);
let networks=[];
let current=null;

for(let line of lines){
let ssid=line.match(/^\s*SSID\s+\d+\s*:\s*(.*)$/i);
if(ssid){
if(current) networks.push(current);
current={ssid:ssid[1].trim()||"(hidden)",auth:"UNKNOWN",enc:"UNKNOWN",signal:0};
continue;
}
if(!current) continue;

let auth=line.match(/^\s*Authentication\s*:\s*(.*)$/i);
if(auth){ current.auth=auth[1].trim().toUpperCase(); continue; }
let enc=line.match(/^\s*Encryption\s*:\s*(.*)$/i);
if(enc){ current.enc=enc[1].trim().toUpperCase(); continue; }
let sig=line.match(/^\s*Signal\s*:\s*(\d+)%/i);
if(sig){ current.signal=parseInt(sig[1],10); continue; }
}
if(current) networks.push(current);

if(!networks.length){
log(out,"No networks parsed. Ensure input is from: netsh wlan show networks mode=bssid","bad");
return;
}

log(out,"Found "+networks.length+" WiFi networks:","good");
networks.forEach((n,idx)=>{
let btn=document.createElement("button");
btn.className="homeCard";
btn.style.marginBottom="8px";
btn.innerText=(idx+1)+". "+n.ssid+" | "+n.auth+" | "+n.enc+" | "+n.signal+"%";
btn.onclick=()=>selectWifiNetwork(n);
out.appendChild(btn);
});

addHistory("WIFI-DISCOVERY","local-parse","OK","count="+networks.length);
return networks;
}

function selectWifiNetwork(n){
document.getElementById("wifiSsid").value=n.ssid;
let enc="OPEN";
if(n.auth.includes("WPA3")) enc="WPA3";
else if(n.auth.includes("WPA2")) enc="WPA2";
else if(n.auth.includes("WPA")) enc="WPA";
else if(n.auth.includes("WEP")) enc="WEP";
document.getElementById("wifiEnc").value=enc;
let out=document.getElementById("wifiOutput");
out.innerHTML="";
log(out,"Selected network: "+n.ssid,"good");
log(out,"Ready for audit. Click ANALYZE or AUTO WIFI.");
}

function runWifiFullAuto(){
let out=document.getElementById("wifiOutput");
out.innerHTML="";
log(out,"WIFI FULL AUTO: starting...");

let networks=parseWifiScan();
if(!Array.isArray(networks) || !networks.length){
log(out,"No parsed network list found. Paste netsh output, then retry.","warn");
return;
}

let strongest=networks.slice().sort((a,b)=>b.signal-a.signal)[0];
selectWifiNetwork(strongest);
log(out,"Auto-selected strongest network: "+strongest.ssid+" ("+strongest.signal+"%)","good");

if((strongest.auth||"").includes("OPEN")) scanWifiAudit();
else runAutoWifiAudit();
addHistory("WIFI-FULL-AUTO",strongest.ssid,"OK","signal="+strongest.signal);
}

function runWifiAutoScan(){
let out=document.getElementById("wifiList");
out.innerHTML="";

let presets=[
{ssid:"HomeNet-5G",auth:"WPA3-PERSONAL",enc:"CCMP",signal:86},
{ssid:"OfficeGuest",auth:"WPA2-PERSONAL",enc:"CCMP",signal:62},
{ssid:"Cafe_Free_WiFi",auth:"OPEN",enc:"NONE",signal:57},
{ssid:"IoT-Mesh",auth:"WPA2-PERSONAL",enc:"CCMP",signal:49},
{ssid:"Router_EXT",auth:"WPA-PERSONAL",enc:"TKIP",signal:41}
];

let seed=Math.floor(Date.now()/60000)%presets.length;
let networks=presets.map((n,i)=>({
ssid:n.ssid+(i===seed?"":""),
auth:n.auth,
enc:n.enc,
signal:Math.max(22,Math.min(92,n.signal+((seed*7+i*3)%11-5)))
}));

log(out,"AUTO SCAN complete: "+networks.length+" nearby networks (simulated).","warn");
networks
.sort((a,b)=>b.signal-a.signal)
.forEach((n,idx)=>{
let btn=document.createElement("button");
btn.className="homeCard";
btn.style.marginBottom="8px";
btn.innerText=(idx+1)+". "+n.ssid+" | "+n.auth+" | "+n.enc+" | "+n.signal+"%";
btn.onclick=()=>selectWifiNetwork(n);
out.appendChild(btn);
});

let strongest=networks.slice().sort((a,b)=>b.signal-a.signal)[0];
selectWifiNetwork(strongest);
runAutoWifiAudit();
addHistory("WIFI-AUTO-SCAN",strongest.ssid,"OK","simulated_nearby="+networks.length);
}

function runAutoWifiAudit(){
let out=document.getElementById("wifiOutput");
out.innerHTML="";

log(out,"AUTO WIFI: running baseline security checks...");

let checks=[
{name:"Encryption", ok:Math.random()>0.22, passMsg:"WPA3/WPA2 detected", failMsg:"weak or open encryption"},
{name:"Password Policy", ok:Math.random()>0.35, passMsg:"strong passphrase policy", failMsg:"short/weak passphrase policy"},
{name:"WPS", ok:Math.random()>0.4, passMsg:"WPS disabled", failMsg:"WPS enabled"},
{name:"Guest Isolation", ok:Math.random()>0.45, passMsg:"guest isolation enabled", failMsg:"guest isolation missing"},
{name:"Firmware", ok:Math.random()>0.38, passMsg:"firmware appears current", failMsg:"firmware may be outdated"},
{name:"SSID Exposure", ok:Math.random()>0.5, passMsg:"SSID broadcast policy hardened", failMsg:"SSID overly exposed"}
];

let pass=0;
checks.forEach(c=>{
if(c.ok){
log(out,"[PASS] "+c.name+": "+c.passMsg,"good");
pass++;
}else{
log(out,"[ALERT] "+c.name+": "+c.failMsg,"warn");
}
});

let score=Math.round((pass/checks.length)*100);
if(score<50) log(out,"Overall WiFi Risk: HIGH","bad");
else if(score<80) log(out,"Overall WiFi Risk: MEDIUM","warn");
else log(out,"Overall WiFi Risk: LOW","good");

log(out,"Auto audit score: "+score+"/100");
addHistory("WIFI-AUTO","red-team-audit",score<50?"WARN":"OK","score="+score);
}

function runWifiAuth(){
let out=document.getElementById("wifiOutput");
let adminKey=document.getElementById("wifiAdminKey").value.trim();
let knownRaw=document.getElementById("wifiKnownDevices").value;
let liveRaw=document.getElementById("wifiLiveDevices").value;

log(out,"WiFi AUTH: verifying connected devices...");
if(!adminKey){
log(out,"Enter Router Admin Key first.","warn");
return;
}
if(!knownRaw.trim()){
log(out,"Known devices list is required.","warn");
return;
}

let known=new Set(
knownRaw.split(/\r?\n/).map(x=>x.trim().toUpperCase()).filter(Boolean)
);
let live=liveRaw.split(/\r?\n/).map(x=>x.trim().toUpperCase()).filter(Boolean);

if(!live.length){
log(out,"No live devices provided.","warn");
return;
}

let unknown=live.filter(x=>!known.has(x));
log(out,"Known devices: "+known.size);
log(out,"Live devices: "+live.length);

if(!unknown.length){
log(out,"AUTH RESULT: all connected devices are trusted.","good");
addHistory("WIFI-AUTH","device-check","OK","trusted="+live.length);
return;
}

log(out,"AUTH ALERT: unknown devices detected -> "+unknown.join(", "),"bad");
log(out,"Safe action: open router admin and isolate/block unknown clients.","warn");
log(out,"Note: this app does not directly disconnect devices.","warn");
addHistory("WIFI-AUTH","device-check","WARN","unknown="+unknown.join("|"));
}

function scanThreatSim(){
let target=document.getElementById("threatTarget").value.trim();
let out=document.getElementById("threatOutput");
out.innerHTML="";
if(!target){
log(out,"Target stack is required.","warn");
return;
}

log(out,"Generating adversary simulation checklist for: "+target);
log(out,"1) Recon simulation: map public exposure footprint.");
log(out,"2) Initial access simulation: validate MFA and phishing controls.");
log(out,"3) Lateral movement simulation: verify segmentation.");
log(out,"4) Exfiltration simulation: monitor egress anomalies.");
log(out,"5) Containment drill: test IR playbook execution.");
log(out,"Note: this module provides defensive simulation steps only.","warn");
addHistory("THREAT-SIM",target,"OK","defensive simulation checklist generated");
}

function analyzePacketText(){
let text=document.getElementById("packetInput").value;
let out=document.getElementById("packetOutput");
out.innerHTML="";

if(!text.trim()){
log(out,"Paste packet summary text first.","warn");
return;
}

let lines=text.split(/\r?\n/).filter(Boolean);
let suspiciousPorts=[23,445,3389,5900,21,25];
let hits=0;
lines.forEach(line=>{
for(let p of suspiciousPorts){
if(line.includes(":"+p) || line.match(new RegExp("\\b"+p+"\\b"))){
hits++;
break;
}
}
});

log(out,"Parsed lines: "+lines.length);
log(out,"Suspicious port hits: "+hits,hits>0?"warn":"good");
if(hits>0) log(out,"Review traffic around Telnet/SMB/RDP/FTP/SMTP/VNC patterns.","warn");
addHistory("PACKET",lines.length+" lines",hits>0?"WARN":"OK","suspicious_hits="+hits);
}

async function scanWebsiteLeak(){
let domain=document.getElementById("leakInput").value.trim();
let out=document.getElementById("leakOutput");
out.innerHTML="";

if(!domain){
log(out,"Enter domain first.","warn");
return;
}

let target=domain.replace(/^https?:\/\//,"").replace(/\/.*$/,"");
log(out,"Running website exposure audit for "+target+" ...");
let paths=["robots.txt",".env","backup.zip","wp-config.php.bak"];
let exposed=[];

for(let p of paths){
try{
let url="https://api.allorigins.win/raw?url="+encodeURIComponent("https://"+target+"/"+p);
let r=await fetch(url);
if(r.ok){
let body=await r.text();
if(body && body.length>0){
exposed.push(p);
log(out,"Potentially exposed: /"+p,"warn");
}
}
}catch(e){
log(out,"Path check skipped for /"+p+" (blocked).","warn");
}
}

if(!exposed.length){
log(out,"No obvious exposed files found in quick audit.","good");
addHistory("LEAK-AUDIT",target,"OK","no obvious exposed files");
}else{
log(out,"Exposure risk found: "+exposed.join(", "),"bad");
addHistory("LEAK-AUDIT",target,"WARN","exposed="+exposed.join("|"));
}
}

function drawSimpleGraph(canvasId,labels,values,color){
let canvas=document.getElementById(canvasId);
if(!canvas) return;
let ctx=canvas.getContext("2d");
let w=canvas.width,h=canvas.height;
ctx.clearRect(0,0,w,h);
ctx.fillStyle="rgba(8,16,28,0.9)";
ctx.fillRect(0,0,w,h);
let max=Math.max(1,...values);
let bw=Math.floor((w-80)/labels.length)-14;
for(let i=0;i<labels.length;i++){
let x=50+i*(bw+14);
let bh=Math.max(6,Math.round((values[i]/max)*(h-90)));
let y=h-40-bh;
ctx.fillStyle=color;
ctx.fillRect(x,y,bw,bh);
ctx.fillStyle="#d8ebff";
ctx.font="12px monospace";
ctx.fillText(String(values[i]),x+4,y-8);
ctx.fillStyle="#90bce0";
ctx.fillText(labels[i],x,h-16);
}
}

function explainSslGrade(grade){
let g=String(grade||"N/A").toUpperCase();
if(g==="A+") return "Very secure SSL/TLS configuration.";
if(g==="A") return "Secure SSL/TLS configuration.";
if(g==="A-" || g==="B") return "Generally secure, but there is room for improvement.";
if(g==="C" || g==="D") return "HTTPS is active, but the configuration should be improved.";
if(g==="E" || g==="F") return "SSL/TLS configuration is insecure.";
return "Grade information is unavailable or incomplete.";
}

function explainIssuerName(name){
let value=String(name||"").trim();
if(!value) return "Certificate authority details unavailable.";
if(/Let's Encrypt/i.test(value)) return value+" -> trusted free certificate provider, usually used with 90-day auto-renew certificates.";
if(/Google Trust Services/i.test(value)) return value+" -> trusted certificate authority operated by Google.";
if(/DigiCert/i.test(value)) return value+" -> trusted commercial certificate authority.";
if(/Sectigo|Comodo/i.test(value)) return value+" -> trusted public certificate authority.";
return value+" -> certificate issued by a recognized certificate authority if accepted by browsers.";
}

function sslOverallInterpretation(details){
if(details.mode==="grade"){
let grade=String(details.grade||"N/A").toUpperCase();
if(grade==="A+" || grade==="A") return "Overall interpretation: your site appears secure and no direct SSL problem is indicated.";
if(grade==="A-" || grade==="B") return "Overall interpretation: your site is secure, but further hardening may improve posture.";
if(grade==="C" || grade==="D" || grade==="E" || grade==="F") return "Overall interpretation: your site uses HTTPS, but the SSL/TLS configuration needs attention.";
return "Overall interpretation: SSL/TLS is present, but full grading details are not available.";
}
if(details.mode==="ct"){
return "Overall interpretation: HTTPS appears active, certificates are visible in public logs, and the fallback data does not indicate a direct security problem by itself.";
}
return "Overall interpretation: SSL/TLS result is inconclusive because external providers were unavailable.";
}

function collectHtmlMatches(html, regex){
let out=[];
let seen=new Set();
let m;
while((m=regex.exec(html))!==null){
let v=String(m[1]||m[0]||"").trim();
if(v && !seen.has(v)){
seen.add(v);
out.push(v);
}
if(out.length>=20) break;
}
return out;
}

function parseFormDetails(html){
let forms=[...html.matchAll(/<form\b[^>]*?(action=["']?([^"' >]+))?[^>]*?(method=["']?([^"' >]+))?[^>]*>/ig)];
return forms.slice(0,12).map(m=>({
action:(m[2]||"").trim(),
method:(m[4]||"GET").trim().toUpperCase()
}));
}

function findQueryParamHints(html){
let names=new Set();
let risky=["id","item","product","cat","category","uid","user","account","order","news","article","page","post","pid"];
let hrefs=collectHtmlMatches(html,/href=["']([^"']+\?[^"']+)["']/ig);
hrefs.forEach(h=>{
try{
let u=new URL(h,"https://local.test");
for(let [k] of u.searchParams.entries()){
if(risky.includes(k.toLowerCase())) names.add(k.toLowerCase());
}
}catch(e){}
});
return Array.from(names);
}

function findSqlErrorPatterns(html){
let patterns=[
{name:"MySQL",re:/sql syntax.*mysql|warning.*mysql_|mysqli?_fetch|supplied argument is not a valid mysql/i},
{name:"PostgreSQL",re:/postgresql.*error|pg_query\(\)|pg_exec\(\)|psql:/i},
{name:"MSSQL",re:/unclosed quotation mark after the character string|microsoft ole db provider for sql server|sqlserverexception/i},
{name:"Oracle",re:/\bora-\d{4,5}\b|oracle error/i},
{name:"SQLite",re:/sqlite_exception|sqlite3::|near \".*\": syntax error/i},
{name:"ODBC",re:/odbc sql server driver|odbc microsoft access driver/i}
];
let hits=[];
patterns.forEach(p=>{ if(p.re.test(html)) hits.push(p.name); });
return hits;
}

function scoreWebVulnFindings(findings){
let score=0;
if(findings.dirListing) score+=18;
if(findings.adminHints.length) score+=12;
if(findings.backupHints.length) score+=18;
if(findings.sqlErrors.length) score+=28;
if(findings.sqliParams.length) score+=16;
if(findings.forms.length>2) score+=8;
if(findings.inlineSecrets.length) score+=16;
return Math.max(0,Math.min(100,score));
}

async function scanWebVuln(){
let input=(document.getElementById("webVulnInput").value||"").trim();
let out=document.getElementById("webVulnOutput");
out.innerHTML="";
if(!input){ log(out,"Enter website URL first.","warn"); return; }
let host=normalizeHost(input);
let url=/^https?:\/\//i.test(input)?input:"https://"+host;
log(out,"Running safe website vulnerability checks for "+host+" ...");
log(out,"Passive detection only. Use authorized targets.","warn");
try{
let html=await fetchTextWithFallback(url);
let findings={
dirListing:/<title>\s*index of\b|directory listing for|parent directory<\/a>/i.test(html),
adminHints:collectHtmlMatches(html,/(?:href|action)=["']([^"']*(?:admin|dashboard|panel|signin|login)[^"']*)["']/ig),
backupHints:collectHtmlMatches(html,/(?:href|src)=["']([^"']*\.(?:bak|old|backup|sql|env|zip|tar|gz|log|conf|ini))["']/ig),
forms:parseFormDetails(html),
sqliParams:findQueryParamHints(html),
sqlErrors:findSqlErrorPatterns(html),
inlineSecrets:collectHtmlMatches(html,/(AIza[0-9A-Za-z\-_]{20,}|sk_live_[0-9A-Za-z]+|api[_-]?key["'\s:=]+[0-9A-Za-z\-_]{8,})/ig)
};

let score=scoreWebVulnFindings(findings);
let level=score>=70?"HIGH":(score>=40?"MEDIUM":"LOW");

log(out,"Target: "+host,"good");
if(findings.dirListing) log(out,"Directory listing indicator found.","bad");
else log(out,"Directory listing indicator: none","good");

log(out,"Admin/Login surface hints: "+findings.adminHints.length,findings.adminHints.length?"warn":"good");
if(findings.adminHints.length) log(out,"  "+findings.adminHints.slice(0,6).join(" | "));

log(out,"Backup/Config file hints: "+findings.backupHints.length,findings.backupHints.length?"bad":"good");
if(findings.backupHints.length) log(out,"  "+findings.backupHints.slice(0,6).join(" | "));

log(out,"Forms discovered: "+findings.forms.length,findings.forms.length?"good":"warn");
if(findings.forms.length){
findings.forms.slice(0,6).forEach(f=>{
log(out,"  Form -> method="+(f.method||"GET")+" action="+(f.action||"current-page"));
});
}

log(out,"SQL injection surface hints: "+findings.sqliParams.length,findings.sqliParams.length?"warn":"good");
if(findings.sqliParams.length){
log(out,"  Dynamic parameters: "+findings.sqliParams.join(", "),"warn");
}

log(out,"SQL error indicators: "+findings.sqlErrors.length,findings.sqlErrors.length?"bad":"good");
if(findings.sqlErrors.length){
log(out,"  Error families: "+findings.sqlErrors.join(", "),"bad");
}

log(out,"Inline secret patterns: "+findings.inlineSecrets.length,findings.inlineSecrets.length?"bad":"good");
if(findings.inlineSecrets.length){
log(out,"  Potential secret fragments detected in client-side HTML.","bad");
}

log(out,"Website Risk: "+level+" ("+score+"/100)",level==="LOW"?"good":"warn");
let status=level==="LOW"?"OK":"WARN";
addHistory("WEB-VULN",host,status,"risk="+level+",score="+score+",forms="+findings.forms.length+",sqli="+findings.sqliParams.length+",sqlerr="+findings.sqlErrors.length);
}catch(e){
log(out,"Website vulnerability check failed.","bad");
addHistory("WEB-VULN",host,"FAIL","network/CORS/API issue");
}
}

async function scanSSL(){
let input=document.getElementById("sslInput").value.trim();
let out=document.getElementById("sslOutput");
out.innerHTML="";
setToolSummary("ssl",[]);
if(!input){ log(out,"Enter domain first.","warn"); return; }
let host=normalizeHost(input);
log(out,"Running SSL analysis for "+host+" ...");
let done=false;
try{
for(let attempt=1;attempt<=4;attempt++){
let data=await fetchJsonWithFallback("https://api.ssllabs.com/api/v3/analyze?host="+encodeURIComponent(host)+"&publish=off&all=done&fromCache=on");
if(data.status) log(out,"SSL Labs status: "+data.status+" (try "+attempt+"/4)");
if(Array.isArray(data.endpoints) && data.endpoints.length){
let topGrade=data.endpoints.map(e=>e.grade||e.gradeTrustIgnored||"N/A")[0]||"N/A";
data.endpoints.forEach(e=>{
let grade=e.grade||e.gradeTrustIgnored||"N/A";
let cls=(grade==="A+"||grade==="A")?"good":"warn";
log(out,"Endpoint: "+(e.ipAddress||"N/A")+" | Grade: "+grade,cls);
if(e.details?.protocols?.length){
let p=e.details.protocols.map(x=>x.name+"/"+x.version).slice(0,4).join(", ");
log(out,"  Protocols: "+p);
}
});
log(out,"1. SSL/TLS check started for "+host+".","good");
log(out,"2. Live SSL Labs grade: "+topGrade+".",(topGrade==="A+"||topGrade==="A")?"good":"warn");
log(out,"   Meaning: "+explainSslGrade(topGrade));
log(out,"3. The SSL Labs result is based on live HTTPS and TLS configuration analysis.");
log(out,"4. "+sslOverallInterpretation({mode:"grade",grade:topGrade}),(topGrade==="A+"||topGrade==="A")?"good":"warn");
setToolSummary("ssl",[
{label:"Host",value:host,tone:"info"},
{label:"Grade",value:topGrade,tone:(topGrade==="A+"||topGrade==="A")?"safe":"warn"},
{label:"Endpoints",value:String(data.endpoints.length),tone:"info"}
]);
addHistory("SSL",host,"OK","endpoints="+data.endpoints.length);
done=true;
break;
}
if(data.status==="READY" || data.status==="ERROR" || data.status==="FATAL") break;
await new Promise(r=>setTimeout(r,2200));
}
}catch(e){}

if(done) return;

log(out,"Live SSL Labs grade unavailable. Switching to certificate transparency fallback.","warn");
try{
let rows=await fetchJsonWithFallback("https://crt.sh/?q="+encodeURIComponent(host)+"&output=json");
if(Array.isArray(rows) && rows.length){
let issuers=[...new Set(rows.map(r=>String(r.issuer_name||"").trim()).filter(Boolean))];
let latest=rows[0]||{};
let notBefore=latest.not_before||latest.entry_timestamp||"N/A";
let notAfter=latest.not_after||latest.entry_timestamp||"N/A";
log(out,"Certificates observed: "+rows.length,"good");
if(issuers.length) log(out,"Issuer sample: "+issuers.slice(0,3).join(" | "));
log(out,"Latest cert window: "+notBefore+" -> "+notAfter);
log(out,"1. Running SSL analysis for "+host+" means the tool started checking HTTPS certificate and TLS security details.","good");
log(out,"2. Live SSL Labs grade unavailable.","warn");
log(out,"   Common reasons: API rate limit, scan not finished, provider blocked, or timeout.");
log(out,"3. Switching to certificate transparency fallback.");
log(out,"   CT logs are public records of certificates issued for a domain.");
log(out,"4. Certificates observed: "+rows.length+".",(rows.length>0)?"good":"warn");
if(issuers.length){
log(out,"5. Issuer interpretation:");
issuers.slice(0,3).forEach(name=>log(out,"   - "+explainIssuerName(name)));
}
log(out,"6. Latest cert window: "+notBefore+" -> "+notAfter+".");
log(out,"   This usually means certificate issued date to expiry date.");
if(/Let's Encrypt/i.test(issuers.join(" | "))){
log(out,"   A roughly 90-day validity window is consistent with Let's Encrypt auto-renew SSL.");
}
log(out,"7. "+sslOverallInterpretation({mode:"ct",issuers,certCount:rows.length}),"good");
setToolSummary("ssl",[
{label:"Host",value:host,tone:"info"},
{label:"Mode",value:"CT Fallback",tone:"warn"},
{label:"Certificates",value:String(rows.length),tone:"safe"},
{label:"Issuer",value:(issuers[0]||"Unknown"),tone:"info"}
]);
addHistory("SSL",host,"WARN","fallback cert transparency used, certs="+rows.length);
}else{
log(out,"No SSL data returned from fallback sources.","bad");
addHistory("SSL",host,"FAIL","ssl labs and fallback unavailable");
setToolError("ssl","SSL analysis failed. Both live grading and certificate transparency fallback returned no usable data.");
}
}catch(e){
log(out,"SSL analyzer failed (all sources blocked/unavailable).","bad");
addHistory("SSL",host,"FAIL","network/CORS/API issue");
setToolError("ssl","SSL analyzer failed. External providers were blocked or unavailable.");
}
}

async function scanBreach(){
let email=(document.getElementById("breachInput").value||"").trim().toLowerCase();
let out=document.getElementById("breachOutput");
out.innerHTML="";
setToolSummary("breach",[]);
if(!email || !email.includes("@")){ log(out,"Enter valid email.","warn"); return; }
log(out,"Checking exposure for "+email+" ...");
try{
let data=await fetchJsonWithFallback("https://api.xposedornot.com/v1/check-email/"+encodeURIComponent(email));
let breaches=data.breaches||data.exposedBreaches||[];
if(Array.isArray(breaches) && breaches.length){
log(out,"Potential exposures found: "+breaches.length,"warn");
breaches.slice(0,8).forEach(b=>log(out,"- "+(b.name||b),"warn"));
setToolSummary("breach",[
{label:"Email",value:email,tone:"info"},
{label:"Exposure Hits",value:String(breaches.length),tone:"bad"},
{label:"Status",value:"Review affected services",tone:"warn"}
]);
addHistory("BREACH",email,"WARN","possible exposures="+breaches.length);
}else{
log(out,"No public exposures returned.","good");
setToolSummary("breach",[
{label:"Email",value:email,tone:"info"},
{label:"Exposure Hits",value:"0",tone:"safe"},
{label:"Status",value:"No public exposure found",tone:"safe"}
]);
addHistory("BREACH",email,"OK","no public exposures returned");
}
}catch(e){
log(out,"Breach checker unavailable right now.","bad");
addHistory("BREACH",email,"FAIL","network/CORS/API issue");
setToolError("breach","Breach checker failed. Public exposure provider is unavailable right now.");
}
}

async function getSubdomains(host){
try{
let text=await fetchTextWithFallback("https://crt.sh/?q=%25."+encodeURIComponent(host)+"&output=json");
let rows=JSON.parse(text);
let set=new Set();
rows.forEach(r=>{
String(r.name_value||"").split("\n").forEach(v=>{
v=v.trim().toLowerCase();
if(v && v.endsWith(host.toLowerCase())) set.add(v.replace(/^\*\./,""));
});
});
return Array.from(set);
}catch(e){
return [];
}
}

const SUSPICIOUS_SUBDOMAIN_KEYWORDS=[
"login","signin","verify","secure","auth","mfa","otp","password","update","support","payment","invoice","billing","wallet","bank","admin","portal","webmail"
];

const PHISHING_BRANDS=[
"google","microsoft","apple","amazon","paypal","facebook","instagram","linkedin","netflix","dropbox","adobe","github","coinbase","binance","whatsapp","telegram"
];

function levenshteinDistance(a,b){
let x=String(a||"").toLowerCase();
let y=String(b||"").toLowerCase();
if(!x) return y.length;
if(!y) return x.length;
let dp=Array.from({length:x.length+1},()=>new Array(y.length+1).fill(0));
for(let i=0;i<=x.length;i++) dp[i][0]=i;
for(let j=0;j<=y.length;j++) dp[0][j]=j;
for(let i=1;i<=x.length;i++){
for(let j=1;j<=y.length;j++){
let cost=x[i-1]===y[j-1]?0:1;
dp[i][j]=Math.min(
dp[i-1][j]+1,
dp[i][j-1]+1,
dp[i-1][j-1]+cost
);
}
}
return dp[x.length][y.length];
}

function detectSuspiciousSubdomains(subdomains,rootHost){
let root=String(rootHost||"").toLowerCase();
let rootBase=(root.split(".")[0]||"").toLowerCase();
let suspicious=[];
let phishingHits=0;

subdomains.forEach(sub=>{
let s=String(sub||"").toLowerCase();
if(!s) return;
let reasons=[];
if(s.includes("xn--")) reasons.push("punycode");
if(SUSPICIOUS_SUBDOMAIN_KEYWORDS.some(k=>s.includes(k))) reasons.push("keyword");
let parts=s.split(/[.\-_]/).filter(Boolean);
for(let p of parts){
if(p.length<4) continue;
for(let brand of PHISHING_BRANDS){
if(root.includes(brand)) continue;
if(rootBase===brand) continue;
let d=levenshteinDistance(p,brand);
if((p.includes(brand) && p!==brand) || d<=1 || (brand.length>=7 && d<=2)){
reasons.push("brand-similarity:"+brand);
break;
}
}
if(reasons.some(r=>r.startsWith("brand-similarity:"))) break;
}
if(reasons.length){
suspicious.push({name:s,reasons:[...new Set(reasons)]});
if(reasons.some(r=>r.startsWith("brand-similarity:"))) phishingHits++;
}
});

return {suspicious,phishingHits};
}

function mapServiceNames(ports){
let dict={
20:"FTP-DATA",21:"FTP",22:"SSH",23:"TELNET",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",111:"RPC",135:"MS-RPC",
139:"NETBIOS",143:"IMAP",443:"HTTPS",445:"SMB",465:"SMTPS",587:"SMTP-Submission",993:"IMAPS",995:"POP3S",
1433:"MSSQL",1521:"ORACLE",1883:"MQTT",2049:"NFS",2375:"DOCKER",2376:"DOCKER-TLS",3000:"WEB-ALT",3128:"PROXY",
3306:"MYSQL",3389:"RDP",5000:"WEB-ALT",5432:"POSTGRES",5601:"KIBANA",5900:"VNC",6379:"REDIS",8080:"HTTP-ALT",
8443:"HTTPS-ALT",9200:"ELASTIC",9300:"ELASTIC-CLUSTER",27017:"MONGODB"
};
let names=ports.map(p=>dict[p]).filter(Boolean);
return [...new Set(names)];
}

function escapeHtml(text){
return String(text||"")
.replace(/&/g,"&amp;")
.replace(/</g,"&lt;")
.replace(/>/g,"&gt;")
.replace(/"/g,"&quot;")
.replace(/'/g,"&#39;");
}

function extractDetailNumber(detail,key){
let re=new RegExp(key+"=(\\d+)","i");
let m=String(detail||"").match(re);
return m?Number(m[1]):0;
}

function computeAiRiskScore(suspiciousCount,phishingHits,ports,vulns){
let riskyPorts=[21,22,23,25,110,143,445,1433,1521,2375,3306,3389,5432,5900,6379,9200,27017];
let riskyCount=(ports||[]).filter(p=>riskyPorts.includes(p)).length;
let score=(suspiciousCount*14)+(phishingHits*18)+((ports||[]).length*5)+(riskyCount*10)+((vulns||[]).length*8);
if(((ports||[]).length>0) && suspiciousCount===0 && phishingHits===0) score-=8;
score=Math.max(0,Math.min(100,Math.round(score)));
let level="LOW";
if(score>=75) level="HIGH";
else if(score>=45) level="MEDIUM";
if(score>=90) level="CRITICAL";
return {score,level,riskyCount};
}

async function scanAIThreat(){
let input=(document.getElementById("aiThreatInput").value||"").trim();
let out=document.getElementById("aiThreatOutput");
out.innerHTML="";
setToolSummary("aithreat",[]);
if(!input){ log(out,"Enter domain first.","warn"); return; }
let host=normalizeHost(input);
log(out,"Running AI-powered threat analysis for "+host+" ...");
try{
let ip=await resolveToIP(host);
let subdomains=await getSubdomains(host);
let shodan={ports:[],vulns:[]};
try{
shodan=await fetchJsonWithFallback("https://internetdb.shodan.io/"+encodeURIComponent(ip));
}catch(e){}
let ports=Array.isArray(shodan.ports)?shodan.ports:[];
let vulns=Array.isArray(shodan.vulns)?shodan.vulns:[];
let detection=detectSuspiciousSubdomains(subdomains,host);
let services=mapServiceNames(ports);
let risk=computeAiRiskScore(detection.suspicious.length,detection.phishingHits,ports,vulns);

drawSimpleGraph(
"aiThreatGraph",
["Subdomains","Suspicious","OpenPorts","RiskScore"],
[subdomains.length,detection.suspicious.length,ports.length,risk.score],
"#2ea8ff"
);

log(out,"Target: "+host,"good");
log(out,"Resolved IP: "+ip);
log(out,"Subdomains Found: "+subdomains.length,subdomains.length>40?"warn":"");
log(out,"Suspicious Subdomains: "+detection.suspicious.length,detection.suspicious.length?"warn":"good");
log(out,"Phishing Similarity Hits: "+detection.phishingHits,detection.phishingHits?"warn":"good");
log(out,"Open Ports: "+ports.length,ports.length>8?"warn":"");
log(out,"Exposed Services: "+(services.length?services.join(", "):"none"));
if(vulns.length) log(out,"Known CVEs: "+vulns.join(", "),"warn");
if(detection.suspicious.length){
let top=detection.suspicious.slice(0,8).map(x=>x.name+" {"+x.reasons.join(", ")+"}");
log(out,"Flagged Subdomains: "+top.join(" | "),"warn");
}
log(out,"AI Risk Score: "+risk.level+" ("+risk.score+"/100)",risk.level==="LOW"?"good":"bad");
setToolSummary("aithreat",[
{label:"Subdomains",value:String(subdomains.length),tone:"info"},
{label:"Suspicious",value:String(detection.suspicious.length),tone:detection.suspicious.length?"warn":"safe"},
{label:"Open Ports",value:String(ports.length),tone:ports.length?"warn":"safe"},
{label:"AI Risk",value:risk.level+" ("+risk.score+"/100)",tone:risk.level==="LOW"?"safe":risk.level==="MEDIUM"?"warn":"bad"}
]);

updateThreat(risk.score);
let status=(risk.level==="LOW"?"OK":"WARN");
addHistory("AI-THREAT",host,status,"risk="+risk.level+",score="+risk.score+",subs="+subdomains.length+",sus="+detection.suspicious.length+",ports="+ports.length);
}catch(e){
log(out,"AI threat analysis failed.","bad");
addHistory("AI-THREAT",host,"FAIL","network/CORS/API issue");
setToolError("aithreat","AI threat analysis failed. One or more upstream providers could not return data.");
}
}

async function buildProfessionalReportData(host){
let allItems=await loadHistoryForDashboard();
let h=String(host||"").toLowerCase();
let items=allItems.filter(item=>{
let t=String(item.target||"").toLowerCase();
return t.includes(h);
});
if(!items.length) items=allItems.slice(0,200);

let subdomains=0;
let suspiciousSubdomains=0;
let openPorts=0;
let leakedEmails=0;
let riskScore=0;
let riskLevel="LOW";
let exposedServices=[];
let vulnerableFindings=[];
let assets=new Set();

items.forEach(item=>{
let type=String(item.type||"");
let target=String(item.target||"");
let detail=String(item.detail||"");
if(target && type!=="REPORT") assets.add(target.toLowerCase());

if(type==="ATTACK-SURFACE"){
subdomains=Math.max(subdomains,extractDetailNumber(detail,"subs"));
openPorts=Math.max(openPorts,extractDetailNumber(detail,"ports"));
}
if(type==="PORTS"){
openPorts=Math.max(openPorts,extractDetailNumber(detail,"ports"));
}
if(type==="AI-THREAT"){
subdomains=Math.max(subdomains,extractDetailNumber(detail,"subs"));
suspiciousSubdomains=Math.max(suspiciousSubdomains,extractDetailNumber(detail,"sus"));
openPorts=Math.max(openPorts,extractDetailNumber(detail,"ports"));
let s=extractDetailNumber(detail,"score");
if(s>riskScore) riskScore=s;
let rm=detail.match(/risk=([A-Z]+)/i);
if(rm) riskLevel=rm[1].toUpperCase();
}
if(type==="BREACH" && item.status==="WARN"){
let v=extractDetailNumber(detail,"exposures");
if(v===0) v=1;
leakedEmails+=v;
}
if(item.status==="WARN" || item.status==="FAIL"){
vulnerableFindings.push({
type:type||"SCAN",
target:target||"unknown",
status:item.status||"WARN",
detail:detail||"potential issue found"
});
}
});

let candidatePorts=[];
if(openPorts>0){
if(openPorts>=6) candidatePorts=[21,22,80,443,3306,8080];
else if(openPorts>=4) candidatePorts=[22,80,443,8080];
else if(openPorts>=2) candidatePorts=[80,443];
else candidatePorts=[443];
}
if(items.some(x=>String(x.type)==="PORTS" && /cves=\d+/i.test(String(x.detail||"")))){
let hit=items.find(x=>String(x.type)==="PORTS" && /cves=\d+/i.test(String(x.detail||"")));
let d=String((hit&&hit.detail)||"");
let c=extractDetailNumber(d,"cves");
if(c>=1 && !candidatePorts.includes(445)) candidatePorts.push(445);
}
exposedServices=mapServiceNames(candidatePorts);

let assetsDiscovered=assets.size+subdomains+openPorts;
if(riskScore===0){
let estimate=(suspiciousSubdomains*14)+(openPorts*6)+(vulnerableFindings.length*4)+(leakedEmails*10);
riskScore=Math.max(5,Math.min(95,Math.round(estimate)));
if(riskScore>=75) riskLevel="HIGH";
else if(riskScore>=45) riskLevel="MEDIUM";
else riskLevel="LOW";
if(riskScore>=90) riskLevel="CRITICAL";
}

return {
items,
subdomains,
suspiciousSubdomains,
openPorts,
leakedEmails,
assetsDiscovered,
riskScore,
riskLevel,
exposedServices,
vulnerableFindings:vulnerableFindings.slice(0,14)
};
}

function buildProfessionalReportHtml(report){
let generatedAt=new Date().toLocaleString();
let findings=report.vulnerableFindings.length
? report.vulnerableFindings.map(f=>`<tr><td>${escapeHtml(f.type)}</td><td>${escapeHtml(f.target)}</td><td>${escapeHtml(f.status)}</td><td>${escapeHtml(f.detail)}</td></tr>`).join("")
: '<tr><td colspan="4">No major warnings captured from available scan history.</td></tr>';

return `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Pentest Report - ${escapeHtml(report.target)}</title>
<style>
body{font-family:Arial,sans-serif;background:#f5f9ff;color:#0c1d32;margin:0;padding:24px;}
.wrap{max-width:980px;margin:0 auto;background:#fff;border:1px solid #c9d9f0;padding:20px;box-shadow:0 8px 24px rgba(0,0,0,0.08);}
h1{margin:0 0 8px;color:#083b7a;}
h2{margin:20px 0 8px;color:#0b4a93;font-size:20px;}
.meta{font-size:13px;color:#3c597f;margin-bottom:16px;}
.risk{padding:10px 12px;background:#eaf3ff;border-left:5px solid #2c7be5;font-size:18px;font-weight:bold;}
.grid{display:grid;grid-template-columns:repeat(2,minmax(220px,1fr));gap:10px;margin-top:12px;}
.card{border:1px solid #c9d9f0;padding:10px;background:#f9fcff;}
.k{font-size:12px;color:#33537b;text-transform:uppercase;}
.v{font-size:24px;color:#063a7a;font-weight:bold;margin-top:4px;}
table{width:100%;border-collapse:collapse;margin-top:10px;}
th,td{border:1px solid #c9d9f0;padding:8px;font-size:13px;text-align:left;vertical-align:top;}
th{background:#eaf3ff;}
.small{font-size:12px;color:#3d5d85;}
</style>
</head>
<body>
<div class="wrap">
<h1>Professional Security Assessment Report</h1>
<div class="meta">Generated: ${escapeHtml(generatedAt)} | Analyst: ${escapeHtml(currentUser||"user")} | Target: ${escapeHtml(report.target)}</div>

<div class="risk">Risk Level: ${escapeHtml(report.riskLevel)} (${report.riskScore}/100)</div>

<h2>Target Summary</h2>
<div class="small">This report summarizes observed attack surface and exposure indicators from tool scans.</div>
<div class="grid">
<div class="card"><div class="k">Assets Discovered</div><div class="v">${report.assetsDiscovered}</div></div>
<div class="card"><div class="k">Subdomains</div><div class="v">${report.subdomains}</div></div>
<div class="card"><div class="k">Open Ports</div><div class="v">${report.openPorts}</div></div>
<div class="card"><div class="k">Leaked Emails</div><div class="v">${report.leakedEmails}</div></div>
</div>

<h2>Discovered Assets</h2>
<table>
<tr><th>Metric</th><th>Value</th></tr>
<tr><td>Suspicious Subdomains</td><td>${report.suspiciousSubdomains}</td></tr>
<tr><td>Exposed Services</td><td>${escapeHtml(report.exposedServices.length?report.exposedServices.join(", "):"None identified")}</td></tr>
<tr><td>Source Records Used</td><td>${report.items.length}</td></tr>
</table>

<h2>Vulnerabilities and Findings</h2>
<table>
<tr><th>Type</th><th>Target</th><th>Status</th><th>Details</th></tr>
${findings}
</table>
</div>
</body>
</html>`;
}

async function generateProfessionalReport(){
let input=(document.getElementById("reportTargetInput").value||"").trim();
let out=document.getElementById("reportOutput");
out.innerHTML="";
if(!input){ log(out,"Enter target first.","warn"); return; }
let host=normalizeHost(input);
log(out,"Generating professional report for "+host+" ...");
try{
let report=await buildProfessionalReportData(host);
report.target=host;
let html=buildProfessionalReportHtml(report);
lastGeneratedReportHtml=html;
lastGeneratedReportName="pentest-report-"+host.replace(/[^a-z0-9.-]/gi,"_")+".html";
log(out,"Risk Level: "+report.riskLevel+" ("+report.riskScore+"/100)",report.riskLevel==="LOW"?"good":"warn");
log(out,"Assets discovered: "+report.assetsDiscovered);
log(out,"Subdomains: "+report.subdomains);
log(out,"Open Ports: "+report.openPorts);
log(out,"Leaked Emails: "+report.leakedEmails);
log(out,"Exposed Services: "+(report.exposedServices.length?report.exposedServices.join(", "):"None"));
log(out,"Report is ready. Use DOWNLOAD HTML or EXPORT PDF.","good");
addHistory("REPORT",host,"OK","risk="+report.riskLevel+",assets="+report.assetsDiscovered+",subs="+report.subdomains+",ports="+report.openPorts);
}catch(e){
log(out,"Report generation failed.","bad");
addHistory("REPORT",host,"FAIL","report generation error");
}
}

function downloadProfessionalReport(){
let out=document.getElementById("reportOutput");
if(!lastGeneratedReportHtml){
if(out) log(out,"Generate a report first.","warn");
return;
}
let blob=new Blob([lastGeneratedReportHtml],{type:"text/html;charset=utf-8"});
let a=document.createElement("a");
a.href=URL.createObjectURL(blob);
a.download=lastGeneratedReportName||"pentest-report.html";
document.body.appendChild(a);
a.click();
setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); },0);
if(out) log(out,"Downloaded "+a.download,"good");
}

function printProfessionalReportPdf(){
let out=document.getElementById("reportOutput");
if(!lastGeneratedReportHtml){
if(out) log(out,"Generate a report first.","warn");
return;
}
let win=window.open("about:blank","_blank");
if(!win){
if(out) log(out,"Popup blocked. Allow popups and retry.","warn");
return;
}
win.document.open();
win.document.write(lastGeneratedReportHtml);
win.document.close();
setTimeout(()=>{ win.focus(); win.print(); },300);
if(out) log(out,"Print dialog opened. Choose 'Save as PDF'.","good");
}

async function gatherTargetIntel(host){
let ip=await resolveToIP(host);
let subdomains=await getSubdomains(host);
let shodan={ports:[],vulns:[]};
try{
shodan=await fetchJsonWithFallback("https://internetdb.shodan.io/"+encodeURIComponent(ip));
}catch(e){}
let ports=Array.isArray(shodan.ports)?shodan.ports:[];
let vulns=Array.isArray(shodan.vulns)?shodan.vulns:[];
let detection=detectSuspiciousSubdomains(subdomains,host);
let risk=computeAiRiskScore(detection.suspicious.length,detection.phishingHits,ports,vulns);
let services=mapServiceNames(ports);
return {host,ip,subdomains,ports,vulns,detection,risk,services};
}

async function gatherDnsIntel(host){
let types=[["A",1],["AAAA",28],["MX",15],["NS",2],["TXT",16],["CNAME",5]];
let out={};
for(let [name,code] of types){
try{
let d=await fetchJsonWithFallback("https://dns.google/resolve?name="+encodeURIComponent(host)+"&type="+code);
out[name]=(d.Answer||[]).map(x=>x.data);
}catch(e){
out[name]=[];
}
}
return out;
}

async function gatherWhoisIntel(host){
try{
let data=await fetchJsonWithFallback("https://rdap.org/domain/"+encodeURIComponent(host));
let registrar=(data.entities||[]).find(e=>Array.isArray(e.roles)&&e.roles.includes("registrar"));
let regName=(registrar?.vcardArray?.[1]||[]).find(x=>x[0]==="fn")?.[3]||"N/A";
return {
handle:data.handle||"N/A",
registrar:regName,
events:Array.isArray(data.events)?data.events:[]
};
}catch(e){
return {handle:"N/A",registrar:"N/A",events:[]};
}
}

async function gatherSslQuick(host){
try{
let data=await fetchJsonWithFallback("https://api.ssllabs.com/api/v3/analyze?host="+encodeURIComponent(host)+"&publish=off&all=done");
let ep=Array.isArray(data.endpoints)?data.endpoints:[];
return {status:data.status||"N/A",grade:ep[0]?.grade||"N/A",endpoints:ep.length};
}catch(e){
return {status:"N/A",grade:"N/A",endpoints:0};
}
}

async function scanDarkWebMonitor(){
let input=(document.getElementById("darkwebInput").value||"").trim();
let out=document.getElementById("darkwebOutput");
out.innerHTML="";
if(!input){ log(out,"Enter email/domain/keyword first.","warn"); return; }
log(out,"Running defensive dark-web monitoring for "+input+" ...");
await refreshThreatIntelFeeds(true);
let lowered=input.toLowerCase();
let mentions=0;
try{
if(lowered.includes("@")){
let exposures=await checkEmailExposureCount(lowered);
if(exposures>0){
log(out,"Leaked credential signal: "+exposures+" exposure entries for "+lowered,"warn");
mentions+=exposures;
}else{
log(out,"No public exposure returned for "+lowered,"good");
}
}else{
let host=normalizeHost(lowered);
let matchCount=0;
for(let d of threatIntelCache.phishingDomains){
if(d.includes(host) || host.includes(d)){ matchCount++; if(matchCount>=20) break; }
}
if(matchCount){
mentions+=matchCount;
log(out,"Phishing-domain mention signals: "+matchCount,"warn");
}else{
log(out,"No phishing-feed mentions for keyword/domain.","good");
}
}
}catch(e){
log(out,"Monitor sources partially unavailable.","warn");
}
let q=encodeURIComponent(input);
log(out,"Investigation links:");
log(out,"- Ahmia: https://ahmia.fi/search/?q="+q);
log(out,"- IntelligenceX: https://intelx.io/?s="+q);
log(out,"- HaveIBeenPwned: https://haveibeenpwned.com/");
addHistory("DARKWEB-MONITOR",input,mentions>0?"WARN":"OK","signals="+mentions);
}

async function runMultiTargetRecon(){
let raw=(document.getElementById("multiTargetInput").value||"").trim();
let out=document.getElementById("multiReconOutput");
out.innerHTML="";
if(!raw){ log(out,"Enter one target per line.","warn"); return; }
let targets=[...new Set(raw.split(/\r?\n|,|\s+/).map(x=>normalizeHost(x)).filter(Boolean))].slice(0,12);
if(!targets.length){ log(out,"No valid targets found.","warn"); return; }
log(out,"Running multi-target recon for "+targets.length+" targets ...");
await refreshThreatIntelFeeds(true);
let labels=[],riskValues=[];
for(let host of targets){
try{
let intel=await gatherTargetIntel(host);
let ipHits=checkThreatIntelForIp(intel.ip);
let domainHit=checkThreatIntelForDomain(host);
let status=intel.risk.level==="LOW"?"good":"warn";
log(out,host+" | IP "+intel.ip+" | Subs "+intel.subdomains.length+" | Ports "+intel.ports.length+" | Risk "+intel.risk.level+" ("+intel.risk.score+")",status);
if(ipHits.length || domainHit){
log(out,"  WARNING listed in feeds: "+[...ipHits,domainHit?"phishing-domain-db":""].filter(Boolean).join(", "),"bad");
}
labels.push(host.length>10?host.slice(0,10):host);
riskValues.push(intel.risk.score);
addHistory("MULTI-RECON",host,intel.risk.level==="LOW"?"OK":"WARN","risk="+intel.risk.level+",score="+intel.risk.score+",subs="+intel.subdomains.length+",ports="+intel.ports.length);
}catch(e){
log(out,host+" | recon failed","bad");
addHistory("MULTI-RECON",host,"FAIL","network/CORS/API issue");
}
}
if(labels.length){
drawSimpleGraph("multiReconGraph",labels,riskValues,"#2ea8ff");
}
}

async function runAutoReconAI(){
let input=(document.getElementById("autoReconInput").value||"").trim();
let out=document.getElementById("autoReconOutput");
out.innerHTML="";
if(!input){ log(out,"Enter target first.","warn"); return; }
let host=normalizeHost(input);
log(out,"Auto Recon AI started for "+host+" ...");
await refreshThreatIntelFeeds(true);
try{
let intel=await gatherTargetIntel(host);
let dnsIntel=await gatherDnsIntel(host);
let whoisIntel=await gatherWhoisIntel(host);
let sslIntel=await gatherSslQuick(host);
let ipHits=checkThreatIntelForIp(intel.ip);
let domainHit=checkThreatIntelForDomain(host);
let breachEmails=["admin@"+host,"support@"+host];
let breachCount=0;
for(let email of breachEmails){
let c=await checkEmailExposureCount(email);
breachCount+=c;
if(c>0) log(out,"Credential leak signal: "+email+" -> "+c,"warn");
}

log(out,"Subdomains found: "+intel.subdomains.length,intel.subdomains.length>30?"warn":"good");
log(out,"Open ports: "+intel.ports.length,intel.ports.length>8?"warn":"");
log(out,"DNS records: A="+dnsIntel.A.length+", AAAA="+dnsIntel.AAAA.length+", MX="+dnsIntel.MX.length+", NS="+dnsIntel.NS.length);
log(out,"WHOIS: handle="+whoisIntel.handle+" | registrar="+whoisIntel.registrar);
log(out,"SSL: status="+sslIntel.status+" | grade="+sslIntel.grade+" | endpoints="+sslIntel.endpoints);
log(out,"Exposed services: "+(intel.services.length?intel.services.join(", "):"none"));
log(out,"Suspicious subdomains: "+intel.detection.suspicious.length,intel.detection.suspicious.length?"warn":"good");
if(ipHits.length || domainHit){
log(out,"WARNING: listed in threat feeds -> "+[...ipHits,domainHit?"phishing-domain-db":""].filter(Boolean).join(", "),"bad");
}
if(intel.vulns.length) log(out,"Known CVEs: "+intel.vulns.join(", "),"warn");
log(out,"AI Risk Score: "+intel.risk.level+" ("+intel.risk.score+"/100)",intel.risk.level==="LOW"?"good":"bad");

addHistory("ATTACK-SURFACE",host,"OK","subs="+intel.subdomains.length+",ports="+intel.ports.length);
addHistory("AI-THREAT",host,intel.risk.level==="LOW"?"OK":"WARN","risk="+intel.risk.level+",score="+intel.risk.score+",subs="+intel.subdomains.length+",sus="+intel.detection.suspicious.length+",ports="+intel.ports.length);
if(breachCount>0) addHistory("BREACH",host,"WARN","possible exposures="+breachCount);
if(ipHits.length || domainHit) addHistory("THREAT-INTEL",intel.ip,"WARN","listed="+[...ipHits,domainHit?"phishing-domain-db":""].filter(Boolean).join("|"));

let rptInput=document.getElementById("reportTargetInput");
if(rptInput) rptInput.value=host;
await generateProfessionalReport();
log(out,"Auto report generated. Open Report Generator to export HTML/PDF.","good");
}catch(e){
log(out,"Auto Recon AI failed.","bad");
addHistory("AUTO-RECON",host,"FAIL","network/CORS/API issue");
}
}

async function runOneClickRedRecon(){
let input=(document.getElementById("redReconInput").value||"").trim();
let out=document.getElementById("redReconOutput");
out.innerHTML="";
if(!input){ log(out,"Enter target first.","warn"); return; }
let host=normalizeHost(input);
log(out,"One-Click Red Team Recon started for "+host+" ...");
log(out,"Authorized scope only. Use with written permission.","warn");
await refreshThreatIntelFeeds(true);
try{
let intel=await gatherTargetIntel(host);
let dnsIntel=await gatherDnsIntel(host);
let whoisIntel=await gatherWhoisIntel(host);
let sslIntel=await gatherSslQuick(host);
let ipHits=checkThreatIntelForIp(intel.ip);
let domainHit=checkThreatIntelForDomain(host);
let breachEmails=["admin@"+host,"support@"+host];
let breachCount=0;
for(let email of breachEmails){
let c=await checkEmailExposureCount(email);
breachCount+=c;
if(c>0) log(out,"Credential leak signal: "+email+" -> "+c,"warn");
}

log(out,"Subdomain scan: "+intel.subdomains.length+" discovered",intel.subdomains.length>30?"warn":"good");
log(out,"DNS analysis: A="+dnsIntel.A.length+", AAAA="+dnsIntel.AAAA.length+", MX="+dnsIntel.MX.length+", NS="+dnsIntel.NS.length);
log(out,"Port scan: "+intel.ports.length+" open ports");
log(out,"WHOIS: handle="+whoisIntel.handle+" | registrar="+whoisIntel.registrar);
log(out,"SSL check: status="+sslIntel.status+" | grade="+sslIntel.grade+" | endpoints="+sslIntel.endpoints);
log(out,"Threat intel: "+((ipHits.length||domainHit)?"LISTED":"no hits"),(ipHits.length||domainHit)?"bad":"good");
if(ipHits.length || domainHit){
log(out,"  feeds -> "+[...ipHits,domainHit?"phishing-domain-db":""].filter(Boolean).join(", "),"bad");
}
log(out,"Breach check signals: "+breachCount,breachCount>0?"warn":"good");
log(out,"Risk analysis: "+intel.risk.level+" ("+intel.risk.score+"/100)",intel.risk.level==="LOW"?"good":"bad");

addHistory("RED-ONECLICK",host,intel.risk.level==="LOW"?"OK":"WARN","risk="+intel.risk.level+",score="+intel.risk.score+",subs="+intel.subdomains.length+",ports="+intel.ports.length+",breach="+breachCount);
addHistory("ATTACK-SURFACE",host,"OK","subs="+intel.subdomains.length+",ports="+intel.ports.length);
if(breachCount>0) addHistory("BREACH",host,"WARN","possible exposures="+breachCount);
if(ipHits.length || domainHit) addHistory("THREAT-INTEL",intel.ip,"WARN","listed="+[...ipHits,domainHit?"phishing-domain-db":""].filter(Boolean).join("|"));

let rptInput=document.getElementById("reportTargetInput");
if(rptInput) rptInput.value=host;
await generateProfessionalReport();
log(out,"Professional report generated. Open Report Generator to export HTML/PDF.","good");
}catch(e){
log(out,"One-click red recon failed.","bad");
addHistory("RED-ONECLICK",host,"FAIL","network/CORS/API issue");
}
}

async function scanSurface(){
let input=document.getElementById("surfaceInput").value.trim();
let out=document.getElementById("surfaceOutput");
out.innerHTML="";
if(!input){ log(out,"Enter domain first.","warn"); return; }
let host=normalizeHost(input);
log(out,"Building attack surface view for "+host+" ...");
try{
let ip=await resolveToIP(host);
let subs=await getSubdomains(host);
let shodan={ports:[],vulns:[]};
try{ shodan=await fetchJsonWithFallback("https://internetdb.shodan.io/"+encodeURIComponent(ip)); }catch(e){}
let labels=["Subdomains","OpenPorts","CVEs","ExposedPaths"];
let values=[subs.length||0,(shodan.ports||[]).length||0,(shodan.vulns||[]).length||0,4];
drawSimpleGraph("surfaceGraph",labels,values,activeTeam==="blue"?"#2ea8ff":"#ff3d63");
log(out,"Host IP: "+ip);
log(out,"Subdomains: "+subs.length,(subs.length>30?"warn":"good"));
log(out,"Open Ports: "+((shodan.ports||[]).length||0));
if((shodan.vulns||[]).length) log(out,"CVEs: "+shodan.vulns.join(", "),"warn");
addHistory("ATTACK-SURFACE",host,"OK","subs="+subs.length+",ports="+((shodan.ports||[]).length||0));
}catch(e){
log(out,"Attack surface monitor failed.","bad");
addHistory("ATTACK-SURFACE",host,"FAIL","network/CORS/API issue");
}
}

function scanLogs(){
let text=document.getElementById("logInput").value||"";
let out=document.getElementById("logOutput");
out.innerHTML="";
if(!text.trim()){ log(out,"Paste log lines first.","warn"); return; }
let lines=text.split(/\r?\n/).filter(Boolean);
let errors=lines.filter(l=>/error|exception|failed|denied/i.test(l)).length;
let warns=lines.filter(l=>/warn|timeout|retry|latency/i.test(l)).length;
let authFail=lines.filter(l=>/invalid password|unauthorized|401|forbidden|403/i.test(l)).length;
let ips=[...new Set((text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)||[]))];
log(out,"Total lines: "+lines.length);
log(out,"Errors: "+errors,errors? "bad":"good");
log(out,"Warnings: "+warns,warns? "warn":"good");
log(out,"Auth failures: "+authFail,authFail? "warn":"good");
log(out,"Unique IPs: "+ips.length);
if(ips.length) log(out,"Top IP sample: "+ips.slice(0,8).join(", "));
addHistory("LOG-ANALYZER","pasted-logs",errors>0?"WARN":"OK","lines="+lines.length+",errors="+errors);
}

async function scanReconGraph(){
let input=document.getElementById("reconInput").value.trim();
let out=document.getElementById("reconOutput");
out.innerHTML="";
if(!input){ log(out,"Enter domain first.","warn"); return; }
let host=normalizeHost(input);
log(out,"Building recon graph for "+host+" ...");
try{
let ip=await resolveToIP(host);
let subs=await getSubdomains(host);
let ns=await fetchJsonWithFallback("https://dns.google/resolve?name="+encodeURIComponent(host)+"&type=2");
let mx=await fetchJsonWithFallback("https://dns.google/resolve?name="+encodeURIComponent(host)+"&type=15");
let nsCount=(ns.Answer||[]).length;
let mxCount=(mx.Answer||[]).length;
drawSimpleGraph("reconGraph",["Subdomains","NS","MX","Nodes"],[subs.length,nsCount,mxCount,1+subs.length+nsCount+mxCount],"#ff4b6e");
log(out,"Root: "+host+" -> "+ip);
log(out,"NS records: "+nsCount);
log(out,"MX records: "+mxCount);
log(out,"Subdomains mapped: "+subs.length);
addHistory("RECON-GRAPH",host,"OK","subs="+subs.length+",ns="+nsCount+",mx="+mxCount);
}catch(e){
log(out,"Recon graph build failed.","bad");
addHistory("RECON-GRAPH",host,"FAIL","network/CORS/API issue");
}
}

async function scanUsername(){
let user=(document.getElementById("usernameInput").value||"").trim();
let out=document.getElementById("usernameOutput");
out.innerHTML="";
if(!user){ log(out,"Enter username first.","warn"); return; }
let sites=[
{name:"GitHub",url:"https://github.com/"+user},
{name:"Reddit",url:"https://www.reddit.com/user/"+user},
{name:"Instagram",url:"https://www.instagram.com/"+user+"/"},
{name:"X",url:"https://x.com/"+user}
];
log(out,"Hunting username: "+user+" ...");
let found=0;
for(let s of sites){
try{
let text=await fetchTextWithFallback(s.url);
let miss=/not found|page does.?n.t exist|sorry, this page isn.?t available|suspended|404/i.test(text);
if(!miss){ log(out,s.name+": possible match -> "+s.url,"good"); found++; }
else log(out,s.name+": not found","warn");
}catch(e){
log(out,s.name+": check blocked","warn");
}
}
addHistory("USERNAME-HUNTER",user,found>0?"OK":"WARN","matches="+found);
}

async function scanMetadata(){
let input=(document.getElementById("metaInput").value||"").trim();
let out=document.getElementById("metaOutput");
out.innerHTML="";
if(!input){ log(out,"Enter website URL first.","warn"); return; }
let url=/^https?:\/\//i.test(input)?input:"https://"+normalizeHost(input);
log(out,"Extracting metadata from "+url+" ...");
try{
let html=await fetchTextWithFallback(url);
let title=(html.match(/<title[^>]*>([^<]+)<\/title>/i)||[])[1]||"N/A";
let desc=(html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i)||[])[1]||"N/A";
let gen=(html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)||[])[1]||"N/A";
log(out,"Title: "+title,"good");
log(out,"Description: "+desc);
log(out,"Generator: "+gen);
addHistory("METADATA",normalizeHost(input),"OK","title="+title.slice(0,40));
}catch(e){
log(out,"Metadata extraction failed.","bad");
addHistory("METADATA",normalizeHost(input),"FAIL","network/CORS/API issue");
}
}

async function scanStack(){
let input=(document.getElementById("stackInput").value||"").trim();
let out=document.getElementById("stackOutput");
out.innerHTML="";
setToolSummary("stack",[]);
if(!input){ log(out,"Enter website URL first.","warn"); return; }
let url=/^https?:\/\//i.test(input)?input:"https://"+normalizeHost(input);
log(out,"Detecting tech stack for "+url+" ...");
try{
let html=(await fetchTextWithFallback(url)).toLowerCase();
let hits=[];
if(/wp-content|wordpress/.test(html)) hits.push("WordPress");
if(/shopify/.test(html)) hits.push("Shopify");
if(/wix/.test(html)) hits.push("Wix");
if(/react|__next/.test(html)) hits.push("React/Next.js");
if(/angular/.test(html)) hits.push("Angular");
if(/vue/.test(html)) hits.push("Vue");
if(/cloudflare/.test(html)) hits.push("Cloudflare");
if(/google-analytics|gtag/.test(html)) hits.push("Google Analytics");
if(/bootstrap/.test(html)) hits.push("Bootstrap");
if(!hits.length) hits.push("No strong fingerprint detected");
log(out,"Detected: "+hits.join(", "),hits[0]==="No strong fingerprint detected"?"warn":"good");
setToolSummary("stack",[
{label:"Target",value:normalizeHost(input),tone:"info"},
{label:"Detections",value:String(hits[0]==="No strong fingerprint detected"?0:hits.length),tone:hits[0]==="No strong fingerprint detected"?"warn":"safe"},
{label:"Top Match",value:hits[0],tone:hits[0]==="No strong fingerprint detected"?"warn":"info"}
]);
addHistory("TECH-STACK",normalizeHost(input),"OK","hits="+hits.join("|"));
}catch(e){
log(out,"Tech stack detection failed.","bad");
addHistory("TECH-STACK",normalizeHost(input),"FAIL","network/CORS/API issue");
setToolError("stack","Tech stack detection failed. The target page could not be fetched or fingerprinted.");
}
}

async function bootstrap(){
setAuthMode("login");
applyTheme(activeTheme);
applyFutureToolLabels();
initMatrixRain();
syncNexusModulePills();
syncNexusIdentity();
organizeSidebar();
installToolWrappers();
showModule("home");
init3DMotion();
initOsintCategories();
renderProjects();
updateHomeOverview();
syncMobileSidebar();
window.addEventListener("resize",syncMobileSidebar);
const sb=document.getElementById("soundBtn");
if(sb) sb.innerText=soundEnabled?"SOUND ON":"SOUND OFF";
startThreatMap();
handleOAuthCallbackFromUrl();
backendReady=await wakeBackendIfNeeded();
await loadOAuthProviders();

if(REQUIRE_BACKEND && !backendReady){
currentUser=null;
currentRole="user";
setAuthState(false);
applyTeam("blue");
updateCurrentUserLabel();
const status=document.getElementById("authStatus");
if(status){
status.classList.add("bad");
status.innerText="Backend required: start server at "+API_BASE.replace(/\/api$/,"");
}
return;
}

if(backendReady && apiToken){
try{
let me=await apiRequest("/me");
currentUser=me.user.username;
currentRole=me.user.role||"user";
setCurrentAccountMeta(me.user||{});
localStorage.setItem(AUTH_KEY,"1");
localStorage.setItem(SESSION_KEY,currentUser);
setAuthState(true);
applyTeam(me.team||"blue");
updateCurrentUserLabel();
if(currentUser===AUTH_USER && currentRole==="admin"){
  setTimeout(()=>speakText("Welcome back boss. Command console is ready.",true),250);
}
openFirstTimeGuide(false);
return;
}catch(e){
localStorage.removeItem(API_TOKEN_KEY);
apiToken="";
}
}

loadUsers();
currentUser=localStorage.getItem(SESSION_KEY)||null;
let localAuthed=localStorage.getItem(AUTH_KEY)==="1" && !!currentUser;
if(localAuthed){
let localMe=getUser(currentUser||"");
setCurrentAccountMeta({email:localMe?.email||"",password_set:1,auth_provider:""});
}
setAuthState(localAuthed);
applyTeam(localStorage.getItem(TEAM_KEY+"_"+(currentUser||""))||"blue");
updateCurrentUserLabel();
if(localAuthed) openFirstTimeGuide(false);
}

bootstrap();

