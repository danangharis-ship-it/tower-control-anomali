const crypto = require('node:crypto');
function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||!b)return false;const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&crypto.timingSafeEqual(x,y);}
async function passwordHash(p){if(typeof p.username!=='string'||!p.username.trim())throw Error('Username wajib diisi');if(typeof p.password!=='string'||p.password.length<8||p.password.length>128)throw Error('Password harus 8–128 karakter');if(!process.env.PASSWORD_PEPPER)throw Error('Konfigurasi belum lengkap');return (await new Promise((resolve,reject)=>crypto.scrypt(p.password,process.env.PASSWORD_PEPPER+':'+p.username,64,(err,key)=>err?reject(err):resolve(key)))).toString('hex');}
module.exports=async(req,res)=>{res.setHeader('Cache-Control','no-store');if(req.method!=='POST')return res.status(405).end();try{
const q=typeof req.body==='string'?JSON.parse(req.body):req.body;if(!q||!q.action)throw Error('Invalid request');const p={...(q.data||{})};
if(q.action==='bootstrap')return res.status(403).json({ok:false,error:'Aktivasi publik dinonaktifkan'});
if(q.action==='adminHash'){if(!equal(req.headers['x-admin-secret'],process.env.API_SECRET))return res.status(403).json({ok:false,error:'Tidak berwenang'});return res.status(200).json({ok:true,data:{hash:await passwordHash(p)}});}
if(!process.env.GAS_URL||!process.env.API_SECRET)throw Error('Konfigurasi belum lengkap');
if(q.action==='login'&&!['MULTG','TL'].includes(p.role))throw Error('Pilih jabatan');
if(['login','user'].includes(q.action)){p.hash=await passwordHash(p);delete p.password;}
const r=await fetch(process.env.GAS_URL,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:q.action,data:p,token:q.token,secret:process.env.API_SECRET}),redirect:'follow'});const j=await r.json();return res.status(200).json(j);
}catch(e){return res.status(400).json({ok:false,error:'Permintaan gagal: '+e.message});}};
