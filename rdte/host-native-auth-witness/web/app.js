"use strict";
const form=document.getElementById("login-form"),status=document.getElementById("result"),password=document.getElementById("password"),submit=document.getElementById("verify"),protectedPane=document.getElementById("protected");
function setProgress(completed){
 const steps=[document.getElementById("stage-verify"),document.getElementById("stage-group"),document.getElementById("stage-protected")];
 steps.forEach((node,i)=>{
  node.classList.toggle("completed",completed&&i<2);
  node.classList.toggle("active",completed?i===2:i===0);
  if(completed?i===2:i===0)node.setAttribute("aria-current","step");else node.removeAttribute("aria-current");
 });
}
setProgress(false);
form.addEventListener("submit",async event=>{
 event.preventDefault();
 if(submit.disabled||!form.reportValidity())return;
 const credentials={username:document.getElementById("username").value,password:password.value};
 password.value="";
 submit.disabled=true;protectedPane.hidden=true;
 status.className="status neutral";status.textContent="Checking current host credentials…";
 try{
  const options={method:"POST",credentials:"omit",cache:"no-store",redirect:"error",headers:{"Content-Type":"application/json"},body:JSON.stringify(credentials)};
  const check=await fetch("/api/check",options);
  if(!check.ok)throw Error("denied");
  const result=await check.json();
  if(result.schema!=="host-auth-probe/check-v1"||result.allowed!==true||result.session_created!==false)throw Error("unverified");
  const access=await fetch("/api/protected",options);
  if(!access.ok)throw Error("denied");
  const content=await access.json();
  if(content.schema!=="host-auth-probe/protected-v1"||content.access!=="allowed"||content.session_created!==false)throw Error("unverified");
  status.className="status allowed";status.textContent="Access allowed — native PAM/NSS verified the account and eligible group twice.";
  document.getElementById("welcome").textContent="Protected resource opened for "+content.username;
  protectedPane.hidden=false;setProgress(true);
 }catch{
  status.className="status denied";status.textContent="Access denied or authentication unavailable. No session was created.";setProgress(false);
 }finally{
  credentials.password="";password.value="";submit.disabled=false;
 }
});
