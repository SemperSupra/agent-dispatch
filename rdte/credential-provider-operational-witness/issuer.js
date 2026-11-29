"use strict";
const form=document.getElementById("issue-form"),status=document.getElementById("feedback");
const pass=document.getElementById("password"),btn=document.getElementById("submit");
const result=document.getElementById("result-detail"),empty=document.getElementById("result-empty");
const stepLinks=["nav-identity","nav-policy","nav-result"];
function setStep(step){
 stepLinks.forEach((id,i)=>{
  const node=document.getElementById(id);
  node.classList.toggle("current",i===step);
  if(i===step)node.setAttribute("aria-current","step");
  else node.removeAttribute("aria-current");
 });
}
let key="",intent="";
form.addEventListener("submit",async ev=>{
 ev.preventDefault();if(btn.disabled||!form.reportValidity())return;
 const user=document.getElementById("account").value;
 const pwd=pass.value;pass.value="";btn.disabled=true;result.hidden=true;empty.hidden=false;setStep(0);
 const exact=user+"\0"+pwd;
 if(key===""||intent!==exact){key=crypto.randomUUID();intent=exact;}
 status.className="feedback";status.textContent="Verifying the operating-system identity and native group…";
 try{
  const response=await fetch("/api/issue",{method:"POST",credentials:"omit",cache:"no-store",
    redirect:"error",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({user,password:pwd,idempotency_key:key})});
  if(!response.ok)throw Error("denied");
  const value=await response.json();
  if(value.schema!=="public.host-pam-bao.issue/v1"||value.state!=="issued"||
      typeof value.receipt_id!=="string"||value.credential_delivered!==false||
      value.session_created!==false)throw Error("unverified");
  document.getElementById("receipt").textContent=value.receipt_id;
  result.hidden=false;empty.hidden=true;setStep(2);status.className="feedback allowed";
  status.textContent="Verified native host identity; a scoped OpenBao token was issued.";
 }catch{
  status.className="feedback denied";status.textContent="Request denied or unavailable. No browser session was created.";setStep(0);
 }finally{
  // Never retain native passwords in the DOM, storage, URL or event logs.
  intent="";pass.value="";btn.disabled=false;
 }
});
