const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const db = require('./db');
const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET;
if (!SECRET && process.env.NODE_ENV === 'production') throw new Error('JWT_SECRET must be set in production');
const JWT_SECRET = SECRET || 'local-development-secret-change-before-deploy';
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 180, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use(express.static(path.join(__dirname, '..', 'public')));

function audit(userId, action, type, id) {
  db.prepare('INSERT INTO audit_logs(user_id, action, record_type, record_id) VALUES(?,?,?,?)').run(userId || null, action, type, id || null);
}
function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Sign in required' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'Session expired. Sign in again.' }); }
}
function allow(...roles) { return (req, res, next) => roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'You do not have permission to perform this action' }); }
function visibleComplaintWhere(user) {
  if (user.role === 'admin') return { sql: '1=1', params: [] };
  if (user.role === 'warden') return { sql: 'block = ?', params: [user.block] };
  return { sql: 'user_id = ?', params: [user.id] };
}

// Synthetic demo accounts. Password for all accounts: Demo@123
const seed = async () => {
  const count = db.prepare('SELECT COUNT(*) n FROM users').get().n;
  if (count) return;
  const hash = await bcrypt.hash('Demo@123', 12);
  const add = db.prepare('INSERT INTO users(name,email,password_hash,role,block) VALUES(?,?,?,?,?)');
  const tx = db.transaction(() => {
    add.run('Aarav Mehta','student.a@hostelcare.demo',hash,'student','A');
    add.run('Diya Rao','student.b@hostelcare.demo',hash,'student','B');
    add.run('Rohan Iyer','warden.a@hostelcare.demo',hash,'warden','A');
    add.run('Mira Nair','warden.b@hostelcare.demo',hash,'warden','B');
    add.run('Hostel Administrator','admin@hostelcare.demo',hash,'admin',null);
    const a = db.prepare('SELECT id FROM users WHERE email=?').get('student.a@hostelcare.demo').id;
    const b = db.prepare('SELECT id FROM users WHERE email=?').get('student.b@hostelcare.demo').id;
    const ins = db.prepare('INSERT INTO complaints(user_id,block,category,title,description,priority,status) VALUES(?,?,?,?,?,?,?)');
    ins.run(a,'A','Maintenance','Ceiling fan not working','The fan in room A-204 is not working properly.','Normal','Open');
    ins.run(a,'A','Plumbing','Water leakage in washroom','There is a small leak below the washbasin.','High','In progress');
    ins.run(b,'B','Electrical','Study-room light flickering','The light near desk 4 keeps flickering.','Normal','Open');
  });
  tx();
};

app.post('/api/auth/login', async (req,res) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string' || email.length > 180 || password.length > 100) return res.status(400).json({error:'Enter a valid email and password'});
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email.trim().toLowerCase());
  if (!user || !(await bcrypt.compare(password,user.password_hash))) { audit(null,'LOGIN_FAILED','user',null); return res.status(401).json({error:'Incorrect email or password'}); }
  const payload = { id:user.id, name:user.name, email:user.email, role:user.role, block:user.block };
  const token = jwt.sign(payload,JWT_SECRET,{expiresIn:'4h'});
  audit(user.id,'LOGIN','session',null);
  res.json({token,user:payload});
});
app.get('/api/me',auth,(req,res)=>res.json({user:req.user}));

app.get('/api/complaints',auth,(req,res)=>{
  const scope = visibleComplaintWhere(req.user);
  const rows = db.prepare(`SELECT c.id,c.block,c.category,c.title,c.description,c.priority,c.status,c.created_at,c.updated_at,u.name AS student_name,u.email AS student_email FROM complaints c JOIN users u ON u.id=c.user_id WHERE ${scope.sql.replaceAll('block','c.block').replaceAll('user_id','c.user_id')} ORDER BY c.created_at DESC`).all(...scope.params);
  res.json({complaints:rows});
});
app.post('/api/complaints',auth,allow('student'),(req,res)=>{
  const {category,title,description,priority='Normal'} = req.body || {};
  const valid = (v,max)=>typeof v==='string' && v.trim().length>0 && v.length<=max;
  if (!valid(category,50)||!valid(title,100)||!valid(description,1200)||!['Low','Normal','High'].includes(priority)) return res.status(400).json({error:'Check the complaint fields and try again'});
  const result = db.prepare('INSERT INTO complaints(user_id,block,category,title,description,priority) VALUES(?,?,?,?,?,?)').run(req.user.id,req.user.block,category.trim(),title.trim(),description.trim(),priority);
  audit(req.user.id,'CREATE','complaint',result.lastInsertRowid);
  res.status(201).json({message:'Complaint submitted',id:result.lastInsertRowid});
});
app.patch('/api/complaints/:id/status',auth,allow('warden','admin'),(req,res)=>{
  const id = Number(req.params.id), {status}=req.body || {};
  if (!Number.isSafeInteger(id)||id<1||!['Open','In progress','Resolved'].includes(status)) return res.status(400).json({error:'Invalid complaint or status'});
  const scope = visibleComplaintWhere(req.user);
  const record = db.prepare(`SELECT id FROM complaints WHERE id=? AND ${scope.sql}`).get(id,...scope.params);
  if (!record) return res.status(404).json({error:'Complaint not found in your permitted scope'});
  db.prepare('UPDATE complaints SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(status,id);
  audit(req.user.id,'UPDATE_STATUS','complaint',id);
  res.json({message:'Status updated'});
});
app.get('/api/users',auth,allow('admin'),(req,res)=>{
  const users=db.prepare('SELECT id,name,email,role,block,created_at FROM users ORDER BY role,name').all();
  res.json({users});
});
app.get('/api/audit',auth,allow('admin'),(req,res)=>{
  const logs=db.prepare('SELECT a.id,a.action,a.record_type,a.record_id,a.created_at,u.name AS actor FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC LIMIT 100').all();
  res.json({logs});
});
app.use('/api',(req,res)=>res.status(404).json({error:'API endpoint not found'}));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'..','public','index.html')));
seed().then(()=>app.listen(PORT,()=>console.log(`HostelCare running on http://localhost:${PORT}`)));
