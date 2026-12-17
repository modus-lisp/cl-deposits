// fuzz-running-node.mjs — a stranger's malformed events at a RUNNING node (operator or member),
// over its relay. Reads ev/net/ids (A: a cl-operated ledger, B: a Rust-operated one) and fires every
// event kind with each field missing/empty/huge/wrong-type/negative/0/2^63/2^64-1 and deep nesting.
// Run before a release against both implementations; watch the processes for death, a stuck worker,
// memory or a restart that meets the same event again. SECS, ROLE=dep DEPKEY=<hex> for a depositor.
// Found 2026-12-17: ledger_tag's slice panic on a multibyte d/l tag (deposits-rust, fixed on no-slice-panics).
import * as L from '/mnt/lisp/wt/scratch-review/webrig/lib2.mjs';
import fs from 'fs';
const {rnd,ev,hex,un}=L;
const PORT=7897, now=()=>Math.floor(Date.now()/1000);
const ids=Object.fromEntries(fs.readFileSync('/mnt/lisp/wt/scratch-review/ev/net/ids','utf8').trim().split('\n').map(l=>l.split(' ')));
const A=ids.A, B=ids.B, P1=ids.P1, R2=ids.R2;           // A: cl operator cld1; B: rust operator ref2
const seed=+process.argv[2]||1; let S=BigInt(seed)||1n;
const rngByte=()=>{S^=S<<13n;S^=S>>7n;S^=S<<17n;S&=0xffffffffffffffffn;return Number(S&255n);};
const pick=a=>a[rngByte()%a.length];
const INTS=[0,1,2,127,255,256,65535,65536,2147483647,2147483648,4294967295,4294967296,'9223372036854775807','9223372036854775808','18446744073709551614','18446744073709551615',-1,-9999999999];
const ODD=['',' ','\u0000','é'.repeat(40),'€'.repeat(50),'😀'.repeat(30),'f'.repeat(5000),'0'.repeat(200),'ab:'+'f'.repeat(10),'02'+'f'.repeat(64),'-1','9'.repeat(4000),'sha256('+'a'.repeat(300)+')','wsh('.repeat(500),'\n\r\t','%2e%2e','../../etc','null','{}','[]'];
const HEXES=['','00','ff'.repeat(64),'ab'.repeat(8),'ab'.repeat(16),'ab'.repeat(32),'ab'.repeat(5000),'zz','0',hex(rnd(16)),hex(rnd(32))];
const B64=['','QQ==','/////////w==','AAAA'.repeat(10000),L.hex?Buffer.from(rnd(50)).toString('base64'):'','not@base64!'];
// deeply nested JSON
function deep(n){let v={x:1};for(let i=0;i<n;i++)v={a:v};return v;}
function deepArr(n){let v=[];for(let i=0;i<n;i++)v=[v];return v;}
const oddVal=d=>{const r=rngByte()%12;if(r===0)return null;if(r===1)return true;if(r===2)return INTS[rngByte()%INTS.length];if(r===3)return 1.5e300;if(r===4)return [];if(r===5)return {};if(r===6&&d<4)return [oddVal(d+1),oddVal(d+1)];if(r===7&&d<4)return {[pick(ODD)]:oddVal(d+1)};if(r===8)return new Array(2000).fill('00');if(r===9)return pick(HEXES);return pick(ODD);};
// field sets per action (names the handlers read)
const FIELDS={
 balance_query:['deposit_id'],
 transfer_lock:['transfer_nonce','source_deposit_id','destination_deposit_id','amount','fee','completion_script','timeout_height','transfer_id','op_nonce','op_expiry','signature','operation'],
 transfer_complete:['transfer_id','preimage','scalar','operation'],
 exit_request:['operation','deposit_id'], exit_cancel:['operation','exit_request_id'],
 pay_invoice:['descriptor','invoice','payment_hash','amount_msats','fee_msats','nonce','expiry','witness'],
 deposit_open:['descriptor','deposit_pubkey'],
 make_offer:['deposit_id','min_sats','max_sats','deadline','operator_id'],
 complete_offer:['offer_id','txid','vout'],
 make_invoice:['deposit_id','amount_sats','description'],
 ledger_history:['from','to','deposit_id','event'],
 request_route:['source_ledger','dest_ledger','dest_deposit_id','amount_msats','lock_type','hash','point_p'],
 cosign_update:['operation','update','ledger_hash','operator_id'],
 consent_request:['operation','member_ledger_id'],
 make_invoice:['deposit_id','amount_sats'],
};
// build a JSON content: start from all-fields then perturb
function fuzzParams(action){const f=FIELDS[action]||['x'];const o={};for(const k of f){const r=rngByte()%5;if(r===0)continue;o[k]=oddVal(0);}
 const r=rngByte()%6; if(r===0)o[pick(f)]=deep(500); if(r===1)o[pick(f)]=deepArr(2000); if(r===2)return JSON.stringify(o).repeat(1); if(r===3)return pick(['','{','[1,2','{"a":}','\u0000','not json',JSON.stringify(deep(3000))]); return JSON.stringify(o);}
const ACTIONS=Object.keys(FIELDS);
const KINDS=[9100,9101,9103,9106,9107,9111,9112,20101,20102];
function content(kind){
 if(kind===20101||kind===20102)return fuzzParams(pick(ACTIONS));
 const r=rngByte()%4; if(r===0)return pick(B64); if(r===1)return pick(HEXES); if(r===2)return JSON.stringify(oddVal(0)); return Buffer.from(Array.from({length:rngByte()%200},()=>rngByte())).toString('base64');}
function tags(kind,led,toOp){
 const t=[];const r=rngByte();
 if(kind===9100)t.push(['d', r%3===0?pick(ODD):led]); else t.push(['l', r%3===0?pick(ODD):led]);
 if(kind===20101)t.push(['action',pick([...ACTIONS,pick(ODD),''])]);
 if(toOp)t.push(['p', toOp.slice(-64)]);
 if(rngByte()%3===0)t.push([pick(['e','v','va','i','t','d','l']),pick([...HEXES,...ODD])]);
 return t;}
const DUR=+(process.env.SECS||60)*1000, end=Date.now()+DUR;
const key=process.env.ROLE==='dep'?un(process.env.DEPKEY):rnd(32);  // stranger by default
let sent=0;
const c=await L.client(PORT,null,()=>{});
while(Date.now()<end){
 for(let i=0;i<50;i++){const kind=pick(KINDS);const led=pick([A,B]);const toOp=led===A?P1:R2;
  const e=ev(key,kind,content(kind),tags(kind,led, kind===20101&&rngByte()%2?toOp:null));
  c.pub(e);sent++;}
 await new Promise(r=>setTimeout(r,20));
}
console.log('sent',sent,'events (role',process.env.ROLE||'stranger','seed',seed,')');
process.exit(0);
