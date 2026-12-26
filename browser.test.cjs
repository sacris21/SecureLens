const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {execFileSync} = require('node:child_process');
const html = fs.readFileSync('docs/analyze.html','utf8');
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(match=>match[1]);
const context = vm.createContext({URL,TextDecoder});
new vm.Script(scripts[1]);
vm.runInContext(scripts[0], context);
const run = (text,n=5,w=300,hide=false)=>JSON.parse(JSON.stringify(context.analyze(text,n,w,hide)));
const sample=fs.readFileSync('examples/demo.log','utf8');
const win=fs.readFileSync('windows.jsonl','utf8');
test('synthetic sample stays in sync and private',()=>{
 assert.ok(html.includes(JSON.stringify(sample.replaceAll('\r\n','\n'))));
 const r=run(sample,5,300,true);
 assert.deepEqual([r.failed,r.accepted,r.skipped,r.rows.length],[22,4,1,7]);
 assert.doesNotMatch(JSON.stringify(r),/192\.0|edge-|demo/);
 assert.equal(r.rows[0].follow.line,8);
});
test('Windows and mapped IPv6',()=>{
 const r=run(win,2);
 assert.equal(r.rows.length,1);
 assert.deepEqual(r.rows[0].follow.evidence,[1,2]);
});
test('invalid addresses, dates and empty files',()=>{
 const s=sample.split(/\r?\n/)[0];
 assert.equal(run([s.replace('192.0.2.11','999.0.0.0'),s.replace('03-01','02-30'),'{}','{'].join('\n')).skipped,4);
 assert.equal(run('').rows.length,0);
 assert.throws(()=>run('x\n'.repeat(50001)),/size/);
 assert.throws(()=>run('',0),/limits/);
});
test('inclusive window and submillisecond precision',()=>{
 const s=sample.split(/\r?\n/)[0];
 const later=s.replace('10:00:00Z','11:05:00.000000+01:00');
 assert.equal(run(later+'\n'+s,2).rows[0].peak,2);
 assert.equal(run(later.replace('000000','000001')+'\n'+s,2).rows[0].peak,1);
});
test('desktop parity on 100 shuffled sequences',()=>{
 let seed=903;
 const rand=n=>((seed=(Math.imul(seed,1664525)+1013904223)>>>0)%n);
 const sets=Array.from({length:100},()=>Array.from({length:40},()=>{
  const time=new Date(Date.UTC(2026,1,1,0,0,rand(950))).toISOString();
  return time+' lab-'+rand(3)+' sshd[84]: '+(rand(5)?'Failed':'Accepted')+' password for alice from 192.0.2.'+rand(3)+' port 22 ssh2';
 }));
 const py=process.platform==='win32'?'python':'python3';
 const expected=JSON.parse(execFileSync(py,['-c',
  'import json,sys,securelens; print(json.dumps([securelens.analyze(lines,3,200) for lines in json.load(sys.stdin)]))'],
  {input:JSON.stringify(sets),encoding:'utf8',maxBuffer:8000000}));
 sets.forEach((lines,i)=>{
  const got=run(lines.join('\n'),3,200);
  delete got.redacted;
  for(const row of got.rows)for(const e of [row.first,row.follow])if(e)e.time=e.time.replace('.000000Z','+00:00');
  assert.deepEqual(got,expected[i]);
 });
});
test('peak chart keeps exact identities and caps the displayed rows',()=>{
 const rows=Array.from({length:12},(_,peak)=>({ip:'source-'+peak,host:'lab',peak}));
 const top=context.chartRows(rows);
 assert.equal(top.length,8);
 assert.equal(top[0],rows[11]);
 assert.equal(rows[0].peak,0);
});
test('CSV uses only filtered rows and quotes potentially active cells',()=>{
 const report=run(win,2,300,true);
 const csv=context.reportCSV(report.rows);
 assert.match(csv,/source-1/);
 assert.doesNotMatch(csv,/lab-win|learner|192\.0/);
 assert.equal(csv.trim().split('\r\n').length,2);
 assert.ok(context.reportCSV([{host:' =1,"x"',ip:'a',peak:0,count:1}]).includes('"\' =1,""x"""'));
 assert.ok(html.includes(JSON.stringify(win.replaceAll('\r\n','\n'))));
});
test('timeline follows event times without retaining identities',()=>{
 const times=new Map();
 const data=context.analyze(win.trim().split('\n').reverse().join('\n'),2,300,true,times);
 const trail=JSON.parse(JSON.stringify(context.timeline(data.rows[0],times)));
 assert.deepEqual(trail.map(x=>x.line),[3,2,1]);
 assert.deepEqual(trail.map(x=>x.success),[false,false,true]);
 assert.doesNotMatch(JSON.stringify(trail),/192\.0|lab-win|learner/);
 assert.equal(JSON.stringify(data),JSON.stringify(run(win.trim().split('\n').reverse().join('\n'),2,300,true)));
});
test('timeline avoids duplicate triggers and bounds long lists',()=>{
 const times=new Map();
 const lines=Array(15).fill(sample.split(/\r?\n/)[0]).join('\n');
 const d=context.analyze(lines,15,300,true,times);
 const trail=context.timeline(d.rows[0],times);
 assert.equal(trail.length,11);
 assert.equal(trail[5].omitted,5);
 assert.equal(trail.at(-1).line,15);
 assert.equal(context.timeline({first:null,follow:null},times).length,0);
});
test('window comparison preserves exports and returns only totals',()=>{
 const current=run(sample);
 const before=JSON.stringify(current);
 const summary=context.compareWindows(sample,current,24);
 assert.deepEqual(JSON.parse(JSON.stringify(summary)),[
  {seconds:300,flagged:3,followed:1,peak:7},
  {seconds:24,flagged:3,followed:0,peak:5}
 ]);
 assert.equal(JSON.stringify(current),before);
 assert.throws(()=>context.compareWindows(sample,current,300),/same/);
 for(const seconds of [0,0.5,86401,NaN])assert.throws(()=>context.compareWindows(sample,current,seconds),/limits/);
});
test('comparison respects inclusive Windows boundaries',()=>{
 const r=run(win,2,300,true);
 assert.equal(context.compareWindows(win,r,62)[1].followed,1);
 assert.equal(context.compareWindows(win,r,61)[1].followed,0);
});
test('coverage categorizes skipped lines without including raw data',()=>{
 const first=sample.split(/\r?\n/)[0];
 const records=[first,'','secret unrelated message','{oops','{}',
  '{"EventID":4625}',first.replace('03-01','13-40'),
  first.replace('192.0.2.11','999.0.0.0'),'z'.repeat(16385)];
 const diagnostics=new Map();
 const result=context.analyze(records.join('\n'),5,300,true,new Map(),diagnostics);
 assert.deepEqual([result.failed,result.accepted,result.skipped],[1,0,8]);
 const d=JSON.parse(JSON.stringify(Object.fromEntries(diagnostics)));
 assert.deepEqual(d,{
  blank:{count:1,lines:[2]},unsupported:{count:2,lines:[3,5]},
  json:{count:1,lines:[4]},fields:{count:1,lines:[6]},
  timestamp:{count:1,lines:[7]},address:{count:1,lines:[8]},
  length:{count:1,lines:[9]}
 });
 assert.doesNotMatch(JSON.stringify(d),/secret|999\.0|edge-|demo/);
 assert.equal(JSON.stringify(result),JSON.stringify(run(records.join('\n'),5,300,true)));
});
test('coverage samples at most ten lines per reason and resets across analysis',()=>{
 const diagnostics=new Map();
 const result=context.analyze('unsupported\n'.repeat(23),5,300,true,undefined,diagnostics);
 assert.equal(result.skipped,23);
 assert.equal(diagnostics.get('unsupported').count,23);
 assert.deepEqual(Array.from(diagnostics.get('unsupported').lines),[1,2,3,4,5,6,7,8,9,10]);
 context.analyze(sample,5,300,true,undefined,diagnostics);
 assert.equal(diagnostics.get('unsupported').count,1);
 context.analyze(win,2,300,true,undefined,diagnostics);
 assert.equal(diagnostics.size,0);
});
test('coverage never rounds incomplete input to full or tiny fractions to zero',()=>{
 for(const [n,d,label] of [[0,0,'0'],[0,8,'0'],[1,50000,'<1'],[49999,50000,'<100'],[26,27,'96'],[5,5,'100']])
  assert.equal(context.coveragePercent(n,d),label);
});
test('shared IP counts only exact matches in the login window and clears old state',()=>{
 const counts=new Map(), times=new Map();
 const inspect=(input,n,w)=>context.analyze(input,n,w,true,times,new Map(),counts);
 const mixed=sample.replace('demo','Demo');
 const result=inspect(mixed,5,300);
 assert.equal(counts.get(8),6);
 assert.equal(JSON.stringify(result),JSON.stringify(run(mixed,5,300,true)));
 inspect(sample,2,12);
 assert.equal(counts.get(8),2);
 inspect(win.replaceAll('learner','-'),2,62);
 assert.equal(counts.size,0);
 assert.equal(times.size,3);
 inspect(win.replace('"learner"','"other"'),2,62);
 assert.equal(counts.get(3),1);
 inspect(win.trim().split('\n').map((line,i)=>i===2?line.replace('learner','other'):line).join('\n'),2,62);
 assert.equal(counts.get(3),0);
});
test('1000 malformed records interleaved with valid SSH events remain private',()=>{
 const good=sample.split(/\r?\n/)[0];
 const lines=[];
 for(let i=0;i<1000;i++){
  const secret='private-marker-'+i;
  lines.push(['{"broken":"'+secret,secret+' <b>text</b>',good.replace('edge-01',secret).replace('03-01','02-30'),
   JSON.stringify({EventID:4625,Computer:secret,TargetUserName:[]}),good.replace('demo',secret).replace('192.0.2.11','999.1.1.1')][i%5]);
  if(i%10===0)lines.push(good);
 }
 const reasons=new Map();
 for(const separator of ['\n','\r\n','\r']){
  const r=context.analyze(lines.join(separator),5,300,true,new Map(),reasons);
  assert.deepEqual([r.skipped,r.failed,reasons.size],[1000,100,5]);
  for(const info of reasons.values())assert.deepEqual([info.count,info.lines.length],[200,10]);
  assert.doesNotMatch(JSON.stringify([r,...reasons]),/private-marker|edge-01|192\.0\.2\.11/);
 }
});

test('UTF-8 and BOM-marked UTF-16 preserve Windows evidence and privacy',()=>{
 const input=win.replaceAll('learner','Señora🔒').replace(/\r?\n/g,'\r\n');
 const le=Buffer.from('\uFEFF'+input,'utf16le');
 for(const bytes of [Buffer.from(input),Buffer.from('\uFEFF'+input),le,Buffer.from(le).swap16()]){
  const decoded=context.decodeLog(bytes);
  assert.equal(decoded,input);
  const report=run(decoded,2,300,true);
  assert.deepEqual(report,run(win,2,300,true));
  assert.equal(report.rows[0].follow.line,3);
  assert.doesNotMatch(JSON.stringify(report),/Señora/);
 }
});
test('reject empty, binary, unmarked UTF-16 and truncated input',()=>{
 for(const data of [Buffer.alloc(0),Buffer.from(' \r\n'),Buffer.from([255,254]),Buffer.from([239,187,191])])
  assert.throws(()=>context.decodeLog(data),/empty/);
 for(const data of [Buffer.from('log\0entry'),Buffer.from(win,'utf16le'),Buffer.from([255,254,0,0])])
  assert.throws(()=>context.decodeLog(data),/binary/);
 for(const bytes of [[0xc3],[255,254,65],[254,255,216,0]])
  assert.throws(()=>context.decodeLog(Uint8Array.from(bytes)),TypeError);
});
function mockUI(search='?lang=es'){
 const controls=new Map();
 function element(){
  return {children:[],style:{},value:'',append(child){this.children.push(child)},
   replaceChildren(){this.children=[]},setAttribute(){}};
 }
 function get(id){
  if(!controls.has(id))controls.set(id,element());
  return controls.get(id);
 }
 for(const id of ['threshold','window','alt']){
  Object.defineProperty(get(id),'valueAsNumber',{get(){return Number(this.value)},set(n){this.value=n}});
 }
 get('sample').click=()=>get('sample').onclick();
 get('win').click=()=>get('win').onclick();
 get('rows').querySelector=()=>null;
 get('lab').scrollIntoView=()=>{};
 get('threshold').valueAsNumber=2;
 get('window').valueAsNumber=300;
 const ui=vm.createContext({URL,URLSearchParams,TextDecoder,window:{},
  location:{search,protocol:'file:'},
  document:{getElementById:get,createElement:element,querySelectorAll:()=>[],documentElement:{}}});
 vm.runInContext(scripts.join('\n'),ui);
 return {ui,get};
}
test('failed imports clear previous results and late reads cannot restore them',async()=>{
 const {ui,get}=mockUI();
 const file=bytes=>({size:bytes.length,arrayBuffer:async()=>bytes});
 for(const bad of [Buffer.alloc(0),Buffer.from('abc\0'),Buffer.from([255,254,1])]){
  await ui.load(file(Buffer.from('\uFEFF'+win,'utf16le')));
  assert.equal(get('report').hidden,false);
  assert.equal(get('rows').children.length,1);
  get('private').checked=false;
  get('private').onchange();
  assert.match(JSON.stringify(get('rows')),/learner/);
  await ui.load(file(bad));
  assert.equal(get('status').className,'error');
  assert.equal(get('report').hidden,true);
  assert.equal(get('private').checked,true);
  assert.equal(get('rows').children.length,0);
  assert.equal(vm.runInContext('raw===null && data===null && !filtered.length',ui),true);
 }
 let finish;
 const pending=ui.load({size:win.length,arrayBuffer:()=>new Promise(resolve=>{finish=resolve})});
 get('clear').onclick();
 finish(Buffer.from(win));
 await pending;
 assert.equal(get('report').hidden,true);
 assert.equal(get('status').textContent,'');
});

test('large mixed sample has reproducible counts and hides identifiers',()=>{
 const text=context.largeSample();
 assert.equal(text.split('\n').length,10000);
 const result=run(text,5,300,true);
 assert.deepEqual([result.failed,result.accepted,result.skipped,result.rows.length],[9750,250,0,500]);
 assert.equal(result.rows.filter(r=>r.follow).length,250);
 assert.equal(result.rows.filter(r=>r.first).length,500);
 assert.doesNotMatch(JSON.stringify(result),/192\.0\.2\.|lab-|demo\d/);
 assert.equal(run(text,5,24).rows.filter(r=>r.first).length,0);
});

test('recognizes PAM keyboard-interactive and GSSAPI SSH authentication methods',()=>{
 const lines=[
  '2026-03-01T10:00:00Z edge-01 sshd[201]: Failed keyboard-interactive/pam for invalid user bob from 192.0.2.55 port 50123 ssh2',
  '2026-03-01T10:00:04Z edge-01 sshd[202]: Failed keyboard-interactive for bob from 192.0.2.55 port 50124 ssh2',
  '2026-03-01T10:00:08Z edge-01 sshd[203]: Accepted gssapi-with-mic for bob from 192.0.2.55 port 50125 ssh2'
 ].join('\n');
 const r=run(lines,2,300,true);
 assert.deepEqual([r.failed,r.accepted,r.skipped],[2,1,0]);
 assert.equal(r.rows[0].follow.line,3);
 assert.doesNotMatch(JSON.stringify(r),/bob|edge-01|192\.0\.2\.55/);
});

test('SSH comparison explains inclusive boundaries separately from peak counts',()=>{
 for(const [seconds,lines,peak] of [[24,[4,5,6,7],5],[29,[4,5,6,7],5],[30,[3,4,5,6,7],6]]){
  assert.deepEqual(Array.from(context.loginEvidence(sample,seconds)),lines);
  for(const lang of ['en','es']){
   const {ui,get}=mockUI('?sample=ssh&compare='+seconds+'&lang='+lang);
   assert.equal(get('alt').valueAsNumber,seconds);
   const last=()=>get('comparison').children.at(-1).textContent;
   assert.ok(last().startsWith(seconds+' s · '+lines.length+' / 5'));
   assert.ok(last().endsWith(lines.join(', ')));
   assert.equal(vm.runInContext('comparison[1].peak',ui),peak);
   assert.equal(vm.runInContext('comparison[1].followed',ui),Number(seconds===30));
   assert.equal(vm.runInContext('data.window',ui),300);
   get('lang').onclick();
   assert.ok(last().includes(lang==='en'?'Líneas':'Lines'));
   get('clear').onclick();
   assert.equal(get('comparison').children.length,0);
  }
 }
});
test('a local file identical to the SSH example receives no exercise hints',async()=>{
 const {ui,get}=mockUI('?sample=ssh&compare=30&lang=en');
 const bytes=Buffer.from(sample);
 await ui.load({size:bytes.length,arrayBuffer:async()=>bytes});
 get('compare').onclick();
 assert.equal(get('comparison').children.length,2);
 assert.doesNotMatch(JSON.stringify(get('comparison')),/SSH login on line 8/);
});

test('privacy defaults survive checkbox changes during a pending file read',async()=>{
 const {ui,get}=mockUI();
 let finish;
 const pending=ui.load({size:win.length,arrayBuffer:()=>new Promise(resolve=>{finish=resolve})});
 get('private').checked=false;
 get('private').onchange();
 finish(Buffer.from(win));
 await pending;
 assert.equal(get('private').checked,true);
 assert.equal(vm.runInContext('data.redacted',ui),true);
 assert.doesNotMatch(JSON.stringify(get('rows')),/learner/);
});

for(const lang of ['es','en'])test('local report export consent '+lang,async()=>{
 const {ui,get}=mockUI('?lang='+lang);
 const downloads=[],prompts=[];
 let prints=0,allow=false;
 ui.window.confirm=message=>{prompts.push(message);return allow};
 ui.window.print=()=>prints++;
 ui.Blob=Blob;
 ui.URL={createObjectURL:()=> 'blob:test'};
 ui.setTimeout=()=>{};
 const create=ui.document.createElement;
 ui.document.createElement=tag=>tag==='a'?{click(){downloads.push(this.download)}}:create(tag);
 const exportAll=()=>{for(const id of ['csv','json','pdf'])get(id).onclick()};
 await ui.load({size:win.length,arrayBuffer:async()=>Buffer.from(win)});
 exportAll();
 assert.deepEqual(downloads,['SecureLens-filtered-redacted.csv','SecureLens-redacted.json']);
 assert.equal(prints,1);
 assert.equal(prompts.length,0);
 get('private').checked=false;
 get('private').onchange();
 exportAll();
 assert.equal(prompts.length,3);
 for(const message of prompts)assert.match(message,lang==='es'?/identificadores visibles/:/visible identifiers/);
 assert.equal(downloads.length,2);
 assert.equal(prints,1);
 allow=true;
 exportAll();
 assert.equal(prompts.length,6);
 assert.deepEqual(downloads.slice(2),['SecureLens-filtered.csv','SecureLens.json']);
 assert.equal(prints,2);
});

test('export scope follows pages, filters, language and clearing',()=>{
 const {ui,get}=mockUI();
 get('large').onclick();
 const scope=()=>get('scope').textContent;
 assert.match(scope(),/CSV.*500.*JSON.*500.*PDF.*30/);
 get('filter').value='login';
 get('filter').onchange();
 for(let i=0;i<8;i++)get('next').onclick();
 assert.match(scope(),/CSV.*250.*JSON.*500.*PDF.*10/);
 get('lang').onclick();
 assert.match(scope(),/all sources/);
 get('search').value='no-match';
 get('search').oninput();
 assert.match(scope(),/CSV.*0.*JSON.*500.*PDF.*0/);
 assert.equal(get('csv').disabled,true);
 get('clear').onclick();
 assert.equal(scope(),'');
});

for(const lang of ['en','es'])test('JSON warns about excluded sources in '+lang,()=>{
 const {ui,get}=mockUI('?lang='+lang);
 get('sample').onclick();
 const messages=[];
 ui.window.confirm=msg=>{messages.push(msg);return false};
 get('search').value='no-match';
 get('search').oninput();
 get('json').onclick();
 assert.match(messages[0],/7.*0/);
 assert.match(messages[0],lang==='es'?/fuentes/:/sources/);
 get('search').value='source-1';
 get('search').oninput();
 get('json').onclick();
 assert.match(messages[1],/7.*1/);
});

for(const lang of ['es','en'])test('print summary distinguishes global totals from the current slice in '+lang,()=>{
 const {get}=mockUI('?lang='+lang);
 const scope=()=>get('printScope').textContent;
 get('large').onclick();
 assert.match(scope(),/500.*1–30.*500.*1 \/ 17/);
 get('filter').value='login';
 get('filter').onchange();
 for(let i=0;i<8;i++)get('next').onclick();
 assert.match(scope(),/500.*241–250.*250.*9 \/ 9/);
 assert.match(scope(),lang==='es'?/Totales/:/Totals/);
 get('lang').onclick();
 assert.match(scope(),lang==='es'?/Totals/:/Totales/);
 get('search').value='private-query';
 get('search').oninput();
 assert.match(scope(),/500.*0/);
 assert.doesNotMatch(scope(),/private-query|1 \/ 0|241–250/);
 get('clear').onclick();
 assert.equal(scope(),'');
});

for(const lang of ['es','en'])test('multiple dropped logs never produce a partial report in '+lang,async()=>{
 const {ui,get}=mockUI('?lang='+lang);
 const panel=get('drop');
 panel.classList={remove(){}};
 let reads=0;
 const file={name:'private-name.log',size:win.length,arrayBuffer:async()=>{reads++;return Buffer.from(win)}};
 const drop=files=>panel.ondrop({preventDefault(){},dataTransfer:{files}});
 get('sample').onclick();
 get('private').checked=false;
 get('private').onchange();
 await drop([file,file]);
 assert.equal(reads,0);
 assert.equal(get('report').hidden,true);
 assert.equal(get('private').checked,true);
 assert.equal(get('rows').children.length,0);
 assert.equal(get('scope').textContent,'');
 assert.equal(get('status').className,'error');
 assert.match(get('status').textContent,lang==='es'?/2 archivos/:/2 files/);
 get('lang').onclick();
 assert.match(get('status').textContent,lang==='es'?/2 files/:/2 archivos/);
 assert.doesNotMatch(get('status').textContent,/private-name/);
 await drop([file]);
 assert.equal(reads,1);
 assert.equal(get('report').hidden,false);
 assert.equal(get('status').className,'');
 assert.equal(get('rows').children.length,1);
});

test('a rejected drop cancels an earlier read and clears on reset',async()=>{
 const {ui,get}=mockUI();
 get('drop').classList={remove(){}};
 let finish;
 const pending=ui.load({size:win.length,arrayBuffer:()=>new Promise(resolve=>{finish=resolve})});
 get('drop').ondrop({preventDefault(){},dataTransfer:{files:[{},{},{}]}});
 finish(Buffer.from(win));
 await pending;
 assert.equal(get('report').hidden,true);
 assert.match(get('status').textContent,/3 archivos/);
 get('clear').onclick();
 assert.equal(get('status').textContent,'');
});

for(const lang of ['es','en'])test('print shortcuts cannot reuse consent for visible local identifiers '+lang,async()=>{
 const {ui,get}=mockUI('?lang='+lang);
 const main=get('analysis');
 main.setAttribute=(key,val)=>{if(key==='data-print')main.mode=val};
 get('rows').querySelectorAll=()=>[];
 const shortcut=()=>{
  ui.window.onbeforeprint();
  const mode=main.mode;
  ui.window.onafterprint();
  return mode;
 };
 const file={size:win.length,arrayBuffer:async()=>Buffer.from(win)};
 await ui.load(file);
 assert.equal(shortcut(),'show');
 get('private').checked=false;
 get('private').onchange();
 assert.equal(shortcut(),'guard');
 const printed=[];
 ui.window.print=()=>printed.push(shortcut());
 ui.window.confirm=()=>false;
 get('pdf').onclick();
 assert.deepEqual(printed,[]);
 ui.window.confirm=()=>true;
 get('pdf').onclick();
 assert.deepEqual(printed,['show']);
 assert.equal(shortcut(),'guard');
 ui.window.print=()=>{throw Error('print failed')};
 assert.throws(()=>get('pdf').onclick(),/print failed/);
 assert.equal(shortcut(),'guard');
 get('lang').onclick();
 assert.equal(shortcut(),'guard');
 get('win').onclick();
 get('private').checked=false;
 get('private').onchange();
 assert.equal(shortcut(),'show');
 assert.match(html,/@media print\s*\{\s*#analysis\[data-print="guard"\]\s*\{display:none!important\}/);
 assert.match(html,/#analysis\[data-print="guard"\] \+ #printNotice\{display:block\}/);
});

for(const demo of ['win','sample','large'])test('local files start with standard limits after '+demo,async()=>{
 const {ui,get}=mockUI();
 const file={size:win.length,arrayBuffer:async()=>Buffer.from(win)};
 get(demo).onclick();
 if(demo==='win')assert.equal(vm.runInContext('data.rows.filter(r=>r.first).length',ui),1);
 else get('threshold').value=3;
 get('window').value=120;
 get('alt').value=29;
 const limits=()=>['threshold','window','alt'].map(id=>get(id).valueAsNumber);
 await ui.load(file);
 assert.deepEqual(limits(),[5,300,24]);
 assert.equal(vm.runInContext('data.rows.filter(r=>r.first).length',ui),0);
 get('threshold').value=2;
 get('window').value=90;
 get('alt').value=30;
 await ui.load(file);
 assert.deepEqual(limits(),[2,90,30]);
 assert.equal(vm.runInContext('data.rows.filter(r=>r.first).length',ui),1);
});

test('only the current file read can unlock settings or replace the loading notice',async()=>{
 const {ui,get}=mockUI();
 const locked=value=>{
  for(const id of ['threshold','window','private','apply'])assert.equal(get(id).disabled,value,id);
  assert.ok(!get('clear').disabled && !get('open').disabled);
 };
 let first,second;
 const a=ui.load({name:'secret.log',size:10,arrayBuffer:()=>new Promise(resolve=>{first=resolve})});
 assert.match(get('status').textContent,/Leyendo.*Borrar/);
 assert.doesNotMatch(get('status').textContent,/secret/);
 locked(true);
 get('lang').onclick();
 assert.match(get('status').textContent,/Reading.*Clear/);
 const b=ui.load({size:10,arrayBuffer:()=>new Promise((_,reject)=>{second=reject})});
 first(Buffer.from(win));
 await a;
 locked(true);
 assert.equal(get('report').hidden,true);
 second(new Error('private'));
 await b;
 locked(false);
 assert.match(get('status').textContent,/Unable to read/);
 const c=ui.load({size:10,arrayBuffer:()=>new Promise(resolve=>{first=resolve})});
 get('clear').onclick();
 locked(false);
 first(Buffer.from(win));
 await c;
 assert.equal(get('status').textContent,'');
 await ui.load({size:win.length,arrayBuffer:async()=>Buffer.from(win)});
 locked(false);
 assert.match(get('status').textContent,/Local file/);
});

for(const lang of ['es','en'])test('identify EVTX, gzip and ZIP by content and discard stale results '+lang,async()=>{
 const {ui,get}=mockUI('?lang='+lang);
 const open=bytes=>ui.load({name:'secret.evtx',size:bytes.length,arrayBuffer:async()=>bytes});
 for(const [header,format] of [
  [Buffer.from('ElfFile\0'),'EVTX'],[[31,139,8],'gzip'],
  [[80,75,3,4],'ZIP'],[[80,75,5,6],'ZIP']
 ]){
  await open(Buffer.from(win));
  assert.equal(get('report').hidden,false);
  await open(Buffer.from([...header,255,0]));
  const notice=get('status').textContent;
  assert.ok(notice.includes(format),notice);
  assert.match(notice,format==='EVTX'?/JSONL/:lang==='es'?/Descomprime/:/Extract/);
  assert.doesNotMatch(notice,/secret|learner/);
  assert.equal(get('report').hidden,true);
  assert.equal(get('apply').disabled,false);
  assert.equal(vm.runInContext('raw===null && data===null && !filtered.length',ui),true);
 }
 assert.equal(context.decodeLog(Buffer.from('PK text\nElfFile')), 'PK text\nElfFile');
});

test('classic SSH timestamps are diagnosed, never inferred or counted',()=>{
 const first=sample.split(/\r?\n/)[0];
 const classic=first.replace(/^\S+/,'Mar  1 10:00:00');
 const lines=[classic,first,classic.replace('Mar  1','Dec 31').replace('sshd','sshd-session'),
  classic.replace('sshd','cron'),classic.replace('Mar','Foo'),first.replace('00Z ','00 ')];
 const reasons=new Map(),times=new Map();
 const report=context.analyze(lines.join('\n'),2,300,true,times,reasons);
 assert.deepEqual([...reasons.get('classic').lines],[1,3]);
 assert.deepEqual([...reasons.get('unsupported').lines],[4,5]);
 assert.deepEqual([...reasons.get('timestamp').lines],[6]);
 assert.deepEqual([...times.keys()],[2]);
 assert.deepEqual([report.failed,report.skipped,report.rows[0].first],[1,5,null]);
 assert.doesNotMatch(JSON.stringify([report,...reasons]),/edge-01|demo|192\.0/);
});

test('classic syslog guidance switches languages and clears on a new file',async()=>{
 const {ui,get}=mockUI('?lang=es');
 const bytes=Buffer.from(sample.split(/\r?\n/)[0].replace(/^\S+/,'Mar  1 10:00:00'));
 await ui.load({size:bytes.length,arrayBuffer:async()=>bytes});
 const panel=()=>JSON.stringify(get('coverage-reasons').children);
 assert.match(panel(),/año y desfase UTC/);
 get('lang').onclick();
 assert.match(panel(),/year and UTC offset/);
 assert.doesNotMatch(panel(),/edge-01|192\.0|demo/);
 await ui.load({size:win.length,arrayBuffer:async()=>Buffer.from(win)});
 assert.equal(get('coverage').hidden,true);
 assert.equal(panel(),'[]');
});

for(const lang of ['es','en'])test('syslog exercise isolates the timestamp and recomputes alerts '+lang,async()=>{
 const {ui,get}=mockUI('?sample=syslog&lang='+lang);
 const counts=()=>Array.from(vm.runInContext('[data.failed,data.skipped,!!data.rows[0].first,data.redacted]',ui));
 assert.deepEqual(counts(),[4,1,false,true]);
 assert.equal(get('coverage').open,true);
 assert.equal(get('lesson').hidden,false);
 assert.match(get('swap').textContent,lang==='es'?/completa/:/complete/);
 get('swap').onclick();
 assert.deepEqual(counts(),[5,0,true,true]);
 assert.equal(get('coverage').hidden,true);
 get('lang').onclick();
 assert.match(get('swap').textContent,lang==='es'?/incomplete/:/incompleta/);
 get('threshold').value=6;
 get('apply').onclick();
 assert.deepEqual(counts(),[5,0,false,true]);
 get('swap').onclick();
 assert.equal(get('threshold').valueAsNumber,6);
 assert.deepEqual(counts(),[4,1,false,true]);
 const bytes=Buffer.from(vm.runInContext('raw',ui));
 await ui.load({size:bytes.length,arrayBuffer:async()=>bytes});
 assert.equal(get('lesson').hidden,true);
 get('swap').onclick();
 assert.deepEqual(counts(),[4,1,false,true]);
 get('syslog').onclick();
 get('clear').onclick();
 assert.equal(get('lesson').hidden,true);
 assert.equal(vm.runInContext('raw',ui),null);
});

for(const lang of ['es','en'])test('Windows JSON arrays never produce a partial login report '+lang,async()=>{
 const {ui,get}=mockUI('?lang='+lang);
 const open=text=>ui.load({size:Buffer.byteLength(text),arrayBuffer:async()=>Buffer.from(text)});
 const events=win.trim().split(/\r?\n/);
 for(const array of ['['+events.join(',')+']',' \n[\n'+events.join(',\n')+'\n]\n','[]']){
  await open(win);
  assert.equal(get('report').hidden,false);
  await open(array);
  assert.equal(get('report').hidden,true);
  assert.match(get('status').textContent,lang==='es'?/un objeto por línea/:/one object per line/);
  assert.doesNotMatch(get('status').textContent,/learner|lab-win|192\.0\.2/);
  assert.ok(vm.runInContext('raw===null && data===null && !filtered.length',ui));
 }
 get('lang').onclick();
 assert.match(get('status').textContent,lang==='en'?/un objeto por línea/:/one object per line/);
 await open('[unrelated]\n'+win.trim()+'\n[end]');
 assert.ok(vm.runInContext('data.failed===2 && data.accepted===1 && data.skipped===2',ui));
});

for(const lang of ['es','en'])test('nested Windows records cannot masquerade as standalone events '+lang,async()=>{
 const {ui,get}=mockUI('?lang='+lang);
 const open=text=>ui.load({size:Buffer.byteLength(text),arrayBuffer:async()=>Buffer.from(text)});
 const events=win.trim().split(/\r?\n/);
 await open(win);
 await open('{"events":[\n'+events.join(',\n')+'\n]}');
 assert.equal(get('report').hidden,true);
 assert.match(get('status').textContent,lang==='es'?/objeto JSON.*JSONL/:/JSON object.*JSONL/);
 assert.doesNotMatch(get('status').textContent,/learner|lab-win|192\.0\.2/);
 assert.ok(vm.runInContext('raw===null && data===null && !filtered.length',ui));
 await open('\n'+events[0]+'\n');
 assert.ok(vm.runInContext('data.failed===1 && data.accepted===0',ui));
 await open(win);
 assert.ok(vm.runInContext('data.failed===2 && data.accepted===1 && data.skipped===0',ui));
});

for(const lang of ['es','en'])test('Windows sample explains the login boundary without changing the report '+lang,async()=>{
 const {ui,get}=mockUI('?sample=windows&compare=61&lang='+lang);
 const last=()=>get('comparison').children.at(-1)?.textContent;
 assert.equal(get('alt').valueAsNumber,61);
 assert.match(last(),/^61 s · 1 \/ 2 .* (Líneas|Lines) 2$/);
 assert.equal(vm.runInContext('comparison[1].followed',ui),0);
 const original=vm.runInContext('JSON.stringify(data)',ui);
 get('alt').value=62;
 get('compare').onclick();
 assert.match(last(),/^62 s · 2 \/ 2 .* (Líneas|Lines) 1, 2$/);
 assert.equal(vm.runInContext('comparison[1].followed',ui),1);
 assert.equal(vm.runInContext('JSON.stringify(data)',ui),original);
 get('lang').onclick();
 assert.ok(last().includes(lang==='es'?'Lines':'Líneas'));
 assert.doesNotMatch(JSON.stringify(get('comparison')),/learner|lab-win|192\.0\.2/);
 await ui.load({size:win.length,arrayBuffer:async()=>Buffer.from(win)});
 get('compare').onclick();
 assert.equal(get('comparison').children.length,2);
});
test('comparison links only accept presets for the selected sample',()=>{
 assert.equal(mockUI('?sample=windows&compare=62&lang=en').get('alt').valueAsNumber,62);
 for(const query of ['windows&compare=29','ssh&compare=62','windows&compare=0'])
  assert.equal(mockUI('?sample='+query+'&lang=es').get('comparison').children.length,0);
});

for(const lang of ['es','en'])test('exact search narrows exports and resets on new input '+lang,()=>{
 const {ui,get}=mockUI('?lang='+lang);
 get('large').onclick();
 const search=q=>{get('search').value=q;get('search').oninput()};
 const mode=m=>{get('searchMode').value=m;get('searchMode').onchange()};
 const count=()=>vm.runInContext('filtered.length',ui);
 search('source-1');
 assert.equal(count(),111);
 get('next').onclick();
 mode('ip');
 assert.equal(count(),1);
 assert.equal(get('page').textContent,'1 / 1');
 assert.match(get('scope').textContent,/CSV.*\(1\).*JSON.*\(500\).*PDF.*\(1\)/);
 assert.doesNotMatch(vm.runInContext('reportCSV(filtered)',ui),/source-10/);
 search(' SOURCE-1 ');
 get('lang').onclick();
 assert.equal(count(),1);
 mode('host');
 assert.equal(count(),0);
 assert.equal(get('csv').disabled,true);
 search('host-1');
 assert.equal(count(),25);
 get('filter').value='login';
 get('filter').onchange();
 assert.ok(vm.runInContext("filtered.every(r=>r.follow && r.host==='host-1')",ui));
 search('');
 assert.equal(count(),250);
 get('reset').onclick();
 assert.equal(get('searchMode').value,'contains');
 assert.equal(count(),500);
 mode('ip');
 get('win').onclick();
 assert.equal(get('searchMode').value,'contains');
 assert.equal(get('search').value,'');
});

test('exact IP and host remain separate for visible identifiers',async()=>{
 const {ui,get}=mockUI();
 const rows=['192.0.2.1','192.0.2.10','192.0.2.11'].map((ip,i)=>JSON.stringify({
  ...JSON.parse(win.split('\n')[0]),Computer:i===2?'192.0.2.1':'lab',IpAddress:ip
 })).join('\n');
 await ui.load({size:rows.length,arrayBuffer:async()=>Buffer.from(rows)});
 get('private').checked=false;
 get('private').onchange();
 get('search').value='192.0.2.1';
 get('search').oninput();
 for(const [mode,expected] of [['ip','192.0.2.1'],['host','192.0.2.11']]){
  get('searchMode').value=mode;
  get('searchMode').onchange();
  assert.equal(vm.runInContext("filtered.map(r=>r.ip).join(',')",ui),expected);
 }
 get('private').checked=true;
 get('private').onchange();
 assert.equal(get('search').value,'');
 assert.equal(get('searchMode').value,'contains');
});

for(const lang of ['es','en'])test('page shortcuts respect filtered results and print range '+lang,()=>{
 const {get}=mockUI('?lang='+lang);get('large').onclick();
 const scope=()=>get('scope').textContent;
 assert.equal(get('firstPage').disabled,true);
 assert.equal(get('lastPage').disabled,false);
 get('lastPage').onclick();
 assert.equal(get('page').textContent,'17 / 17');
 assert.equal(get('lastPage').disabled,true);
 assert.equal(get('next').disabled,true);
 assert.match(scope(),lang==='es'?/Filas 481–500/:/Rows 481–500/);
 assert.match(get('printScope').textContent,/481–500/);
 get('filter').value='login';
 get('filter').onchange();
 assert.equal(get('page').textContent,'1 / 9');
 get('lastPage').onclick();
 assert.match(scope(),/241–250.*CSV.*250.*JSON.*500.*PDF.*10/);
 get('firstPage').onclick();
 assert.equal(get('prev').disabled,true);
 assert.match(scope(),/1–30.*PDF.*30/);
 get('search').value='missing-source';
 get('search').oninput();
 assert.equal(get('paging').hidden,true);
 assert.doesNotMatch(scope(),/–/);
 assert.equal(get('page').textContent,'0 / 0');
});

test('unlinked alerts require an alert and exclude logins at the inclusive boundary',async()=>{
 const {ui,get}=mockUI();
 const input=sample.split(/\r?\n/).slice(0,8).join('\n');
 await ui.load({size:input.length,arrayBuffer:async()=>Buffer.from(input)});
 const count=()=>vm.runInContext('filtered.length',ui);
 get('threshold').valueAsNumber=5;
 for(const [seconds,expected] of [[29,1],[30,0],[23,0]]){
  get('window').valueAsNumber=seconds;
  get('window').onchange();
  get('filter').value='unlinked';
  get('filter').onchange();
  assert.equal(count(),expected,String(seconds));
  assert.equal(get('csv').disabled,!expected);
  assert.equal(get('bars').children.length,expected);
 }
});

test('unlinked alerts preserve search, redaction and export scope',()=>{
 const {ui,get}=mockUI();
 get('large').onclick();
 get('filter').value='unlinked';
 get('filter').onchange();
 assert.match(get('scope').textContent,/CSV.*250.*JSON.*500.*PDF.*30/);
 assert.ok(vm.runInContext('filtered.every(r=>r.first&&!r.follow)',ui));
 assert.match(get('guide').textContent,/fuera/);
 get('lang').onclick();
 assert.match(get('guide').textContent,/outside/);
 get('searchMode').value='ip';
 get('search').value='source-3';
 get('search').oninput();
 const csv=vm.runInContext('reportCSV(filtered)',ui);
 assert.match(csv,/"source-3",/);
 assert.doesNotMatch(csv,/192\.0\.2\.|lab-|source-30/);
 get('reset').onclick();
 assert.equal(vm.runInContext('filtered.length',ui),500);
});

test('leaving the analyzer clears local data before history restoration',async()=>{
 const {ui,get}=mockUI();
 await ui.load({size:win.length,arrayBuffer:async()=>Buffer.from(win)});
 get('private').checked=false;
 get('private').onchange();
 get('search').value='sensitive';
 assert.equal(vm.runInContext('data.redacted',ui),false);
 ui.window.onpagehide({persisted:true});
 assert.equal(get('report').hidden,true);
 assert.equal(get('rows').children.length,0);
 assert.equal(get('search').value,'');
 assert.equal(get('private').checked,true);
 assert.ok(vm.runInContext('raw===null && data===null && !filtered.length && !times.size && !matchesByLine.size && !diagnostics.size',ui));
});
test('navigation cancels pending imports but preserves synthetic exercises',async()=>{
 const {ui,get}=mockUI('?lang=en&sample=ssh&compare=29');
 ui.window.onpagehide({persisted:true});
 assert.ok(vm.runInContext('sample && data && comparison',ui));
 let finish;
 const pending=ui.load({size:win.length,arrayBuffer:()=>new Promise(resolve=>{finish=resolve})});
 ui.window.onpagehide({persisted:false});
 finish(Buffer.from(win));
 await pending;
 assert.equal(get('report').hidden,true);
 assert.ok(vm.runInContext('!reading && raw===null && data===null',ui));
});

test('exact IP accepts the mapped Windows address only with visible identifiers',()=>{
 const {ui,get}=mockUI('?sample=windows&lang=es');
 const search=(mode,value)=>{
  get('searchMode').value=mode;
  get('search').value=value;
  get('search').oninput();
  return vm.runInContext('filtered.length',ui);
 };
 assert.equal(search('ip','::ffff:192.0.2.40'),0);
 assert.equal(search('ip','source-1'),1);
 get('private').checked=false;
 get('private').onchange();
 assert.equal(search('ip',' ::FFFF:192.0.2.40 '),1);
 assert.equal(vm.runInContext('filtered[0].peak',ui),2);
 assert.equal(search('ip','::ffff:c000:228'),1);
 assert.equal(search('contains','::ffff:192.0.2.40'),0);
 assert.equal(search('host','::ffff:192.0.2.40'),0);
 assert.equal(search('ip','::ffff:192.0.2.'),0);
 assert.equal(get('csv').disabled,true);
});

test('exact IP normalizes expanded IPv6 without prefix matches',async()=>{
 const {ui,get}=mockUI();
 const bytes=Buffer.from(['2001:db8::1','2001:db8::10'].map(ip=>
  JSON.stringify({...JSON.parse(win.split('\n')[0]),IpAddress:ip})).join('\n'));
 await ui.load({size:bytes.length,arrayBuffer:async()=>bytes});
 get('private').checked=false;
 get('private').onchange();
 get('searchMode').value='ip';
 get('search').value='2001:0DB8:0000:0000:0000:0000:0000:0001';
 get('search').oninput();
 assert.equal(vm.runInContext("filtered.map(r=>r.ip).join(',')",ui),'2001:db8::1');
});
