const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

// Exercise the actual inline report code in a minimal, network-free DOM.
function page(opts={}) {
  const elements = new Map();
  class Element {
    constructor(tag) {
      this.tag=tag; this.children=[]; this.value=''; this.style={};
    }
    append(child) { this.children.push(child); }
    replaceChildren() { this.children=[]; }
    querySelectorAll(tag) { return this.children.filter(c=>c.tag===tag); }
    setAttribute(k,v) { this[k]=v; }
  }
  const get = id => {
    if (!elements.has(id)) elements.set(id,new Element('div'));
    return elements.get(id);
  };
  get('data').textContent=JSON.stringify(opts.report || {
    rows:[
      {host:'edge',ip:'192.0.2.1',peak:4,count:4},
      {host:'other',ip:'192.0.2.1',peak:3,count:3},
      {host:'edge',ip:'192.0.2.10',peak:2,count:2}
    ], threshold:5,window:300,failed:9,accepted:0,skipped:0
  });
  get('filter').value='all';
  const html=fs.readFileSync('dashboard.html','utf8');
  const js=html.split('<script>')[1].split('</script>')[0];
  const ctx = {
    URLSearchParams,
    document:{getElementById:get,createElement:tag=>new Element(tag),documentElement:{}},
    window:{addEventListener(){}},matchMedia:()=>({matches:false}),
    ...(opts.globals||{})
  };
  vm.runInNewContext(js, ctx, {timeout:2000});
  get._ctx = ctx;
  return get;
}

test('bar isolates a host and IP, excluding IP prefixes and other hosts',()=>{
  const get=page(), bar=get('chart').children[0];
  bar.onclick();
  assert.equal(get('rows').children.length,1);
  assert.equal(get('selection').textContent,'Selected source · 192.0.2.1 on edge');
  assert.equal(bar['aria-pressed'],'true');
  bar.onclick();
  assert.equal(get('rows').children.length,3);
});

test('typing leaves exact mode and reset restores all sources',()=>{
  const get=page();
  get('chart').children[1].onclick();
  get('query').value='EDGE';
  get('query').oninput();
  assert.equal(get('rows').children.length,2);
  get('reset').onclick();
  assert.equal(get('selection').textContent,'');
  assert.equal(get('rows').children.length,3);
});

test('dashboard reportCSV neutralizes formula prefixes and disables empty CSV export',()=>{
  const get=page();
  assert.equal(get('csv').disabled,false);
  const csv=get._ctx.reportCSV([{ip:'192.0.2.1',host:'=CMD()',count:4,peak:4}]);
  assert.ok(csv.includes('"\'=CMD()"'));
  get('query').value='no-such-host';
  get('query').oninput();
  assert.equal(get('csv').disabled,true);
});

test('dashboard supports toggling between English and Spanish and reading ?lang=es',()=>{
  const get=page({
    report:{
      rows:[{
        host:'host-1',ip:'source-1',count:6,peak:5,
        first:{time:'2026-03-01T10:00:24+00:00',line:5,evidence:[1,2,3,4,5]},
        follow:{time:'2026-03-01T10:00:30+00:00',line:6,user:'account-1',evidence:[1,2,3,4,5]}
      }],
      threshold:5,window:300,failed:5,accepted:1,skipped:0
    }
  });
  assert.equal(get._ctx.document.documentElement.lang,'en');
  assert.equal(get('lang').textContent,'Español');
  assert.equal(get('title').textContent,'Authentication review');
  get('lang').onclick();
  assert.equal(get._ctx.document.documentElement.lang,'es');
  assert.equal(get('lang').textContent,'English');
  assert.equal(get('title').textContent,'Revisión de accesos');
  assert.match(get('heading').textContent,/Orígenes \(1\)/);
  assert.match(JSON.stringify(get('rows')),/Acceso correcto de account-1/);
  get('chart').children[0].onclick();
  assert.equal(get('selection').textContent,'Origen seleccionado · source-1 en host-1');

  const spanishByQuery=page({globals:{location:{search:'?lang=es'}}});
  assert.equal(spanishByQuery._ctx.document.documentElement.lang,'es');
  assert.equal(spanishByQuery('pdf').textContent,'Imprimir / Guardar PDF');
});
