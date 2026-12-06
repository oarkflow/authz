const fs = require('fs');
const bytes = fs.readFileSync('ops.wasm');
const table = fs.readFileSync('table.txt', 'utf8').trim().split('\n').map(l => { const [n, rest] = l.split(' '); const m = l.match(/^(\S+) (.*) -> (\S+)$/); return {name: m[1], args: m[2] ? m[2].split(' ') : [], res: m[3]}; });
const I32 = [0, 1, -1, 2, 7, 31, 32, 100, -100, 0x7fffffff, -0x80000000, 0x12345678, 0x8000];
const I64 = [0n, 1n, -1n, 2n, 63n, 64n, 1000n, 0x7fffffffffffffffn, -0x8000000000000000n, 0x123456789abcdefn, 0xffffffffn];
const F = [0, -0, 1, -1, 0.5, -2.5, 3.5, -100.75, 1e10, 2147483647, 2147483648, -2147483649, 4294967296, 1.8446744073709552e19, -9.3e18, 1e-40, 3.4028235e38, Infinity, -Infinity, NaN];
const small = [0, 1, 2, 5, 10, 17, 20, 25];
function vals(t, name) { return t === 'i32' ? I32 : t === 'i64' ? I64 : (t === 'f32' ? F.map(Math.fround) : F); }
function fmt(t, v) {
  if (t === 'i32') return (v >>> 0).toString(16);
  if (t === 'i64') return BigInt.asUintN(64, v).toString(16);
  const dv = new DataView(new ArrayBuffer(8));
  if (Number.isNaN(v)) return 'nan';
  if (t === 'f32') { dv.setFloat32(0, v); return dv.getUint32(0).toString(16); }
  dv.setFloat64(0, v); return dv.getBigUint64(0).toString(16);
}
function argstr(t, v) { return fmt(t, v); }
(async () => {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const ex = instance.exports;
  const lines = [];
  for (const f of table) {
    let sets;
    if (f.name.startsWith('prog_')) sets = f.args.map(() => small.concat(f.name === 'prog_gcd' ? [48, 36, 1071, 462] : f.name === 'prog_sort' || f.name === 'prog_mem' || f.name === 'prog_indirect' ? [12345, 99999, -7] : f.name === 'prog_float' ? [1000] : f.name === 'prog_mixed' ? [100, 1000] : []));
    else sets = f.args.map(t => vals(t));
    const combos = f.args.length === 1 ? sets[0].map(a => [a]) : sets[0].flatMap(a => sets[1].map(b => [a, b]));
    for (const c of combos) {
      let r;
      try { r = fmt(f.res, ex[f.name](...c)); } catch (e) { r = 'trap'; }
      lines.push(`${f.name} ${c.map((v, i) => argstr(f.args[i], v)).join(' ')} = ${r}`);
    }
  }
  fs.writeFileSync('ops.expect', lines.join('\n') + '\n');
  console.log(lines.length, 'cases');
})();
