require('dotenv').config();
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const path = require('path');

const required = ['SMTP_USER','SMTP_APP_PASSWORD','SESSION_SECRET'];
for (const key of required) if (!process.env[key]) { console.error(`Missing ${key}. Copy .env.example to .env and configure it.`); process.exit(1); }
if (process.env.SESSION_SECRET.length < 32) { console.error('SESSION_SECRET must be at least 32 characters.'); process.exit(1); }
const app = express();
const db = new Database(path.join(__dirname,'inkhaven.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, password_hash TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS codes(email TEXT NOT NULL, purpose TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, PRIMARY KEY(email,purpose));`);
const mailer = nodemailer.createTransport({service:'gmail',auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_APP_PASSWORD}});
app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'20kb'}));
app.use(session({name:'inkhaven.sid',secret:process.env.SESSION_SECRET,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'lax',secure:process.env.COOKIE_SECURE==='true',maxAge:1000*60*60*24*7}}));
const authLimit=rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false,message:{error:'Too many attempts. Please wait 15 minutes and try again.'}});
app.use('/api/auth',authLimit);
const cleanEmail=v=>String(v||'').trim().toLowerCase();
const validEmail=v=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)&&v.length<=254;
const hashCode=(email,purpose,code)=>crypto.createHmac('sha256',process.env.SESSION_SECRET).update(`${email}|${purpose}|${code}`).digest('hex');
function newCode(){return String(crypto.randomInt(0,1000000)).padStart(6,'0')}
async function issueCode(email,purpose){
 const code=newCode(),now=Date.now();
 db.prepare('INSERT INTO codes(email,purpose,code_hash,expires_at,attempts,created_at) VALUES(?,?,?,?,0,?) ON CONFLICT(email,purpose) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,created_at=excluded.created_at').run(email,purpose,hashCode(email,purpose,code),now+10*60*1000,now);
 try { await mailer.sendMail({from:`INKHAVEN <${process.env.SMTP_USER}>`,to:email,subject:'Your INKHAVEN verification code',text:`Your INKHAVEN verification code is ${code}. It expires in 10 minutes. If you did not request this, you can ignore this email. Never share this code.`,html:`<div style="font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:28px;color:#30291f"><h1 style="color:#526b50">INKHAVEN</h1><p>Your one-time verification code is:</p><p style="font-size:32px;letter-spacing:8px;font-weight:bold">${code}</p><p>This code expires in 10 minutes. Never share it with anyone.</p><small>If you did not request this code, you can ignore this email.</small></div>`}); }
 catch(err){db.prepare('DELETE FROM codes WHERE email=? AND purpose=?').run(email,purpose);console.error('Mail delivery failed:',err.message);throw new Error('The verification email could not be sent. Check the server Gmail configuration.');}
}
function verifyCode(email,purpose,code){
 const row=db.prepare('SELECT * FROM codes WHERE email=? AND purpose=?').get(email,purpose);
 if(!row||row.expires_at<Date.now()||row.attempts>=5)return false;
 db.prepare('UPDATE codes SET attempts=attempts+1 WHERE email=? AND purpose=?').run(email,purpose);
 const expected=Buffer.from(row.code_hash,'hex'),actual=Buffer.from(hashCode(email,purpose,String(code||'')),'hex');
 const ok=expected.length===actual.length&&crypto.timingSafeEqual(expected,actual);
 if(ok)db.prepare('DELETE FROM codes WHERE email=? AND purpose=?').run(email,purpose);
 return ok;
}
app.post('/api/auth/signup',async(req,res)=>{
 try{const email=cleanEmail(req.body.email),password=String(req.body.password||''),name=String(req.body.name||'').trim().slice(0,40);
 if(!validEmail(email)||name.length<1||password.length<10)return res.status(400).json({error:'Enter a valid email, display name, and password of at least 10 characters.'});
 if(db.prepare('SELECT id FROM users WHERE email=?').get(email))return res.status(409).json({error:'An account already exists for this email. Please sign in.'});
 const pendingHash=await bcrypt.hash(password,12);req.session.pendingSignup={email,name,passwordHash:pendingHash};
 await issueCode(email,'signup');res.json({ok:true});}catch(e){res.status(500).json({error:e.message||'Could not start account creation.'});}
});
app.post('/api/auth/verify-signup',async(req,res)=>{
 const email=cleanEmail(req.body.email),pending=req.session.pendingSignup;
 if(!pending||pending.email!==email)return res.status(400).json({error:'Your sign-up session expired. Start again.'});
 if(!verifyCode(email,'signup',req.body.code))return res.status(400).json({error:'That code is incorrect, expired, or has reached its attempt limit.'});
 try{db.prepare('INSERT INTO users(email,name,password_hash,verified,created_at) VALUES(?,?,?,1,?)').run(email,pending.name,pending.passwordHash,Date.now());req.session.pendingSignup=null;req.session.user={email,name:pending.name};res.json({ok:true,email,name:pending.name});}
 catch(e){res.status(409).json({error:'Could not create this account. It may already exist.'});}
});
app.post('/api/auth/login',async(req,res)=>{
 const email=cleanEmail(req.body.email),password=String(req.body.password||'');
 if(!validEmail(email))return res.status(400).json({error:'Enter a valid email address.'});
 const user=db.prepare('SELECT * FROM users WHERE email=? AND verified=1').get(email);
 if(!user||!(await bcrypt.compare(password,user.password_hash)))return res.status(401).json({error:'Email or password is incorrect.'});
 req.session.pendingLogin={email};try{await issueCode(email,'login');res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}
});
app.post('/api/auth/verify-login',(req,res)=>{
 const email=cleanEmail(req.body.email);if(!req.session.pendingLogin||req.session.pendingLogin.email!==email)return res.status(400).json({error:'Your sign-in session expired. Sign in again.'});
 if(!verifyCode(email,'login',req.body.code))return res.status(400).json({error:'That code is incorrect, expired, or has reached its attempt limit.'});
 const user=db.prepare('SELECT email,name FROM users WHERE email=? AND verified=1').get(email);if(!user)return res.status(401).json({error:'Account not found.'});
 req.session.pendingLogin=null;req.session.user=user;res.json({ok:true,email:user.email,name:user.name});
});
app.post('/api/auth/resend-signup',async(req,res)=>{const email=cleanEmail(req.body.email);if(!req.session.pendingSignup||req.session.pendingSignup.email!==email)return res.status(400).json({error:'Start creating your account again.'});try{await issueCode(email,'signup');res.json({ok:true})}catch(e){res.status(500).json({error:e.message})}});
app.post('/api/auth/resend-login',async(req,res)=>{const email=cleanEmail(req.body.email);if(!req.session.pendingLogin||req.session.pendingLogin.email!==email)return res.status(400).json({error:'Sign in again to request a new code.'});try{await issueCode(email,'login');res.json({ok:true})}catch(e){res.status(500).json({error:e.message})}});
app.get('/api/auth/me',(req,res)=>res.json({user:req.session.user||null}));
app.post('/api/auth/logout',(req,res)=>req.session.destroy(()=>{res.clearCookie('inkhaven.sid');res.json({ok:true})}));
app.use(express.static(path.join(__dirname,'public')));
app.listen(Number(process.env.PORT||3000),'127.0.0.1',()=>console.log(`INKHAVEN running at http://127.0.0.1:${process.env.PORT||3000}`));
