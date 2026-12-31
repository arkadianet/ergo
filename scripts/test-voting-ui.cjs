const fs=require('fs'),vm=require('vm'),assert=require('assert/strict');
const source=fs.readFileSync(require('node:path').join(__dirname,'../ergo-api/web/js/voting.js'),'utf8').replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'');
const saved=[],messages=[];
const context=vm.createContext({api:{votes:async()=>context.response,setVotes:async votes=>{saved.push(votes);return{ok:true};}},num:String,getApiKey:()=>'key',messages});
vm.runInContext(source+`
let testInputs=[];
root={querySelector:()=>({textContent:''}),querySelectorAll:()=>testInputs};
refreshSummary=()=>{};refreshCells=()=>{};historyLoaded=true;
buildRows=(params,cfg)=>{testInputs=unionRows(params,cfg).map(r=>({dataset:{id:String(r.id)},value:'',min:'',max:'',validity:{}}));builtKey=rowsKey(params,cfg);};
setStatus=message=>{messages.push(message);};
`,context);
// The browser DOM is stubbed above only for poll/draft lifecycle checks.
// These assertions run the production policy formatter without stubs.
const policy = (p, raw) => { context.p=p; context.raw=raw; return vm.runInContext('desiredPolicy(p,raw)',context); };
const fixed={id:2,current:360,step:10,min:0,max:10000};
assert.match(policy(fixed,'400').text,/increase.*370/);
assert.match(policy(fixed,'350').text,/decrease.*350/);
assert.match(policy(fixed,'360').text,/no vote.*equals/);
assert.match(policy(fixed,'').text,/removes this target/);
assert.match(policy(fixed,'365').text,/alternate/);
assert.equal(policy(fixed,'-1').tone,'warn');
assert.equal(policy(fixed,'1.5').tone,'warn');
assert.match(policy({...fixed,id:3},'400').text,/Step size changes/);
assert.match(policy(null,'400').text,/not currently votable/);
const params=[{id:1,name:'one',current:10,min:0,max:100,step:1},{id:2,name:'two',current:10,min:0,max:100,step:1}];
(async()=>{
// A save replaces the whole target set, and before the first answer there is no
// row to read a target from.
context.response=null;
await vm.runInContext('load()',context);
await vm.runInContext('save()',context);
assert.equal(saved.length,0,'an unread target set is not replaced');
assert.match(messages.at(-1),/not been read/);
// The parameters are public, the saved targets need the key: null until read.
context.response={votable_parameters:params,configured_votes:null};
await vm.runInContext('load()',context);
await vm.runInContext('save()',context);
assert.equal(saved.length,0,'parameters without the saved targets do not replace them');
assert.match(messages.at(-1),/not been read/);
context.response={votable_parameters:params,configured_votes:[{parameter_id:1,target:20},{parameter_id:2,target:30}]};
await vm.runInContext('load()',context);
vm.runInContext("testInputs[0].value='40'",context);
context.response={votable_parameters:params.map(p=>({...p,step:2})),configured_votes:[{parameter_id:1,target:20},{parameter_id:2,target:50}]};
await vm.runInContext('load()',context);
assert.equal(vm.runInContext('testInputs[0].value',context),'40','dirty draft survives metadata rebuild');
assert.equal(vm.runInContext('testInputs[1].value',context),'50','untouched target follows external saved changes');
vm.runInContext("testInputs[0].value=''",context);
await vm.runInContext('load()',context);
assert.equal(vm.runInContext('testInputs[0].value',context),'','blank draft survives refresh');
vm.runInContext("testInputs[0].value='40'",context);
await vm.runInContext('save()',context);
assert.equal(JSON.stringify(saved),'[[{"parameter_id":1,"target":40},{"parameter_id":2,"target":50}]]','a save sends every row');
assert.equal(vm.runInContext("unionRows([], [{parameter_id:9,name:'future',target:1}])[0].id",context),9,'inactive configured targets retained');
console.log('Passed: draft preservation across metadata changes, untouched target refresh, blank drafts, inactive configured targets, no save before the first read.');
})().catch(e=>{console.error(e);process.exitCode=1});
