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
test('failed imports clear previous results and late reads cannot restore them',async()=>{
 const controls=new Map();
 function element(){
  return {children:[],style:{},value:'',append(child){this.children.push(child)},
   replaceChildren(){this.children=[]},setAttribute(){}};
 }
 function get(id){
  if(!controls.has(id))controls.set(id,element());
  return controls.get(id);
 }
 get('threshold').valueAsNumber=2;
 get('window').valueAsNumber=300;
 const ui=vm.createContext({URL,URLSearchParams,TextDecoder,window:{},
  location:{search:'?lang=es',protocol:'file:'},
  document:{getElementById:get,createElement:element,querySelectorAll:()=>[],documentElement:{}}});
 vm.runInContext(scripts.join('\n'),ui);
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

test('filters Windows LogonType, system accounts and loopback with Python parity',()=>{
 const base=JSON.parse(win.trim().split('\n')[0]);
 const rows=[
  {...base,LogonType:10,TargetUserName:'alice'},
  {...base,LogonType:'3',TargetUserName:'dwm-ops'},
  {...base,LogonType:null,TargetUserName:'bob'},
  {...base,LogonType:5,IpAddress:'-'},
  {...base,LogonType:'0',TargetUserName:'SYSTEM'},
  {...base,LogonType:4},
  {...base,LogonType:9},
  {...base,LogonType:3,TargetUserName:'NT AUTHORITY\\SYSTEM'},
  {...base,LogonType:3,TargetUserName:'LOCAL SERVICE'},
  {...base,LogonType:3,TargetUserName:'NETWORK SERVICE'},
  {...base,LogonType:3,TargetUserName:'ANONYMOUS LOGON'},
  {...base,LogonType:2,TargetUserName:'DWM-1'},
  {...base,LogonType:2,TargetUserName:'UMFD-0'},
  {...base,LogonType:3,TargetUserName:'EDGE-HOST$'},
  {...base,LogonType:3,IpAddress:'127.0.0.1'},
  {...base,LogonType:3,IpAddress:'::1'},
  {...base,LogonType:3,IpAddress:'::ffff:127.0.0.1'},
  {...base,LogonType:3,IpAddress:'0.0.0.0'},
  {...base,LogonType:3,IpAddress:'::'},
  {...base,LogonType:'bad'},
  {...base,LogonType:true}
 ];
 const text=rows.map(r=>JSON.stringify(r)).join('\n')+
  '\n2026-03-01T10:00:00Z lab-ssh sshd[10]: Failed password for alice from 127.0.0.1 port 22 ssh2';
 const diagnostics=new Map();
 const got=JSON.parse(JSON.stringify(context.analyze(text,1,300,false,new Map(),diagnostics)));
 delete got.redacted;
 for(const row of got.rows)for(const e of [row.first,row.follow])if(e)e.time=e.time.replace('.000000Z','+00:00');
 const py=process.platform==='win32'?'python':'python3';
 const expected=JSON.parse(execFileSync(py,['-c',
  'import json,sys,securelens; d=securelens.Diagnostics(); r=securelens.analyze(sys.stdin.read().splitlines(),1,300,diagnostics=d); print(json.dumps({"report":r,"filtered":d.skips["Local or service Windows event"][0],"fields":d.skips["Missing or invalid fields"][0]}))'],
  {input:text,encoding:'utf8'}));
 assert.deepEqual(got,expected.report);
 assert.equal(diagnostics.get('filtered').count,expected.filtered);
 assert.equal(diagnostics.get('fields').count,expected.fields);
 assert.doesNotMatch(JSON.stringify([...diagnostics]),/EDGE-HOST\$|SYSTEM/);
});
