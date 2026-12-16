const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

// Exercise the actual inline report code in a minimal, network-free DOM.
function page() {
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
  get('data').textContent=JSON.stringify({
    rows:[
      {host:'edge',ip:'192.0.2.1',peak:4},
      {host:'other',ip:'192.0.2.1',peak:3},
      {host:'edge',ip:'192.0.2.10',peak:2}
    ], threshold:5,window:300,failed:9,accepted:0,skipped:0
  });
  get('filter').value='all';
  const html=fs.readFileSync('dashboard.html','utf8');
  const js=html.split('<script>')[1].split('</script>')[0];
  const ctx = {
    document:{getElementById:get,createElement:tag=>new Element(tag)},
    window:{addEventListener(){}},matchMedia:()=>({matches:false})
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
