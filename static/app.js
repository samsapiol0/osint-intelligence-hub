const tabs = [...document.querySelectorAll(".tab")];
const target = document.getElementById("target");
const label = document.getElementById("inputLabel");
const hint = document.getElementById("hint");
const empty = document.getElementById("empty");
const output = document.getElementById("output");
const errorBox = document.getElementById("error");
const download = document.getElementById("download");
let mode = "public_web";
let results = [];
const config = {
 public_web:["SEARCH TERM","Enter a public topic, organization, or professional profile…","Public-source research only. Do not submit sensitive personal information."],
 username:["USERNAME","Enter a username for an account you own or are authorized to audit…","Automated cross-platform account enumeration is disabled."],
 email:["EMAIL ADDRESS","name@example.com","Checks syntax and domain metadata only; no mailbox probing or breach lookup."],
 phone:["PHONE NUMBER","+1 202 555 0100","Format validation only; no subscriber lookup, precise location, or identity matching."],
 domain:["DOMAIN","example.com","Checks public DNS resolution and TLS certificate metadata."]
};
tabs.forEach(btn=>btn.addEventListener("click",()=>{
 tabs.forEach(x=>x.classList.remove("selected"));btn.classList.add("selected");
 mode=btn.dataset.mode;label.textContent=config[mode][0];target.placeholder=config[mode][1];hint.textContent=config[mode][2];errorBox.textContent="";
}));
document.getElementById("analyze").addEventListener("click", async()=>{
 const value=target.value.trim();errorBox.textContent="";
 if(!value){errorBox.textContent="Enter a value to analyze.";return}
 const button=document.getElementById("analyze");button.disabled=true;button.textContent="ANALYZING…";
 try{
  const response=await fetch("/api/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({mode,value})});
  const data=await response.json();if(!response.ok)throw new Error(data.error||"Analysis failed");
  results.push(data);empty.hidden=true;output.hidden=false;output.textContent=JSON.stringify(data,null,2);download.disabled=false;
 }catch(e){errorBox.textContent=e.message}
 finally{button.disabled=false;button.innerHTML='ANALYZE <b>↗</b>'}
});
target.addEventListener("keydown",e=>{if(e.key==="Enter")document.getElementById("analyze").click()});
download.addEventListener("click",async()=>{
 const response=await fetch("/api/report",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({results})});
 if(!response.ok){errorBox.textContent="Could not export report.";return}
 const blob=await response.blob(),url=URL.createObjectURL(blob),a=document.createElement("a");
 a.href=url;a.download="osint-session-report.json";a.click();URL.revokeObjectURL(url);
});
document.getElementById("reportNav").addEventListener("click",()=>{if(results.length){empty.hidden=true;output.hidden=false;output.textContent=JSON.stringify(results,null,2)}});
