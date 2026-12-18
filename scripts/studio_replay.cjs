'use strict';
// Synthetic reference experiment. No network, external dependencies or file inputs.
const assert=require('node:assert/strict');
const stats={cells:0,indexWrong:0,idWrong:0,idStaleOverwrite:0,guardRejected:0,guardSafe:0,inputUnchanged:0,rowGuardApplied:0,rowGuardRejected:0};
for(const label of ['Approved','Genehmigt','อนุมัติ'])
for(const n of [4,64,512])
for(const reorder of [false,true])
for(const conflict of [false,true]){
 const base={timeline:Array.from({length:n},(_,i)=>({id:'m'+i,date:'2027-01-02',event:label+i,status:'Planned',notes:''})),work:[]};
 const row={...base.timeline[0],status:'Complete'};
 const live=structuredClone(base);
 if(conflict)live.timeline[0].status='Blocked';
 if(reorder)live.timeline.reverse();
 const before=structuredClone(live);
 const target=live.timeline.find(e=>e.id===row.id);
 stats.cells++;
 if(live.timeline[0].id!==row.id)stats.indexWrong++;
 if(target.id!==row.id)stats.idWrong++;
 if(target.status!==base.timeline[0].status)stats.idStaleOverwrite++;
 const merged=structuredClone(live);
 const at=merged.timeline.findIndex(e=>e.id===row.id);
 if(at>=0&&JSON.stringify(merged.timeline[at])===JSON.stringify(base.timeline[0])){
   merged.timeline[at]=row;stats.rowGuardApplied++;
 }else stats.rowGuardRejected++;
 assert.equal(merged.timeline.find(e=>e.id===row.id).status,conflict?'Blocked':'Complete');
 const candidate=()=>{
   if(JSON.stringify(live)!==JSON.stringify(base))throw Error('original plan');
   const p=structuredClone(live);p.timeline[0]=row;return p;
 };
 if(reorder||conflict){assert.throws(candidate,/original plan/);stats.guardRejected++}
 else {assert.deepEqual(candidate().timeline[0],row);stats.guardSafe++}
 assert.deepEqual(live,before);stats.inputUnchanged++;
}
assert.deepEqual(Object.values(stats),[36,18,0,18,27,9,36,18,18]);
console.log(JSON.stringify({mode:'reference simulation',...stats}));
