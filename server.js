import express from "express";
import multer from "multer";
import OpenAI from "openai";
import dotenv from "dotenv";
import helmet from "helmet";
import session from "express-session";
import SQLiteStoreFactory from "connect-sqlite3";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import rateLimit from "express-rate-limit";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

dotenv.config();
const app = express();
const isProd = process.env.NODE_ENV === "production";
if (isProd && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) {
  throw new Error("Set SESSION_SECRET to a random value of at least 32 characters.");
}
if (isProd) app.set("trust proxy", 1);

const dbFile = process.env.DB_FILE || "./data/rating-your-face.sqlite";
fs.mkdirSync(path.dirname(path.resolve(dbFile)), {recursive:true});
const db = new Database(dbFile);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 display_name TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 title TEXT NOT NULL,
 report_json TEXT NOT NULL,
 saved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const SQLiteStore = SQLiteStoreFactory(session);
const openai = process.env.OPENAI_API_KEY ? new OpenAI({apiKey:process.env.OPENAI_API_KEY}) : null;
app.disable("x-powered-by");
app.use(helmet({contentSecurityPolicy:false, crossOriginEmbedderPolicy:false}));
app.use(express.json({limit:"40kb"}));
app.use(express.urlencoded({extended:false}));
app.use(session({
 name:"ryf.sid",
 secret:process.env.SESSION_SECRET || "local-development-only-change-this-secret",
 resave:false, saveUninitialized:false,
 store:new SQLiteStore({db:"sessions.sqlite",dir:path.dirname(path.resolve(dbFile))}),
 cookie:{httpOnly:true,sameSite:"strict",secure:isProd,maxAge:1000*60*60*8}
}));
app.use("/api",(_req,res,next)=>{res.set("Cache-Control","no-store");next();});
app.use(express.static("public"));

const authLimiter=rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false});
const aiLimiter=rateLimit({windowMs:60*60*1000,limit:5,standardHeaders:true,legacyHeaders:false});
const upload=multer({
 storage:multer.memoryStorage(), limits:{fileSize:5*1024*1024,files:1},
 fileFilter:(_r,f,cb)=>cb(null,["image/jpeg","image/png","image/webp"].includes(f.mimetype))
});
const products=[
 {name:"Gentle cleansing",category:"Skin",description:"Wash gently with lukewarm water. If needed, use a mild, fragrance-free cleanser already available at home or in an ordinary shop. Do not scrub."},
 {name:"Clean cool cloth",category:"Skin comfort",description:"A clean cloth dampened with cool water can feel soothing for a short time. Never put ice directly on skin. This does not treat a medical condition."},
 {name:"Plain petroleum jelly",category:"Lips",description:"A small amount of plain petroleum jelly can help protect dry lips. Avoid licking or picking them; stop if irritation occurs."},
 {name:"Clean soft brow brush",category:"Brows",description:"A clean, soft brush can gently arrange brow hairs. Avoid over-plucking and do not share personal grooming tools."},
 {name:"Clean comb",category:"Hair",description:"A clean comb and gentle handling are enough for basic hair grooming. Avoid tight styles that pull."},
 {name:"Shade and hat",category:"Everyday habits",description:"Use shade or a hat outdoors. For extended sun exposure, use suitable broad-spectrum sunscreen when available."}
];
function requireAuth(req,res,next){if(!req.session.userId)return res.status(401).json({error:"Sign in to continue."});next();}
function csrf(req,res,next){
 if(["GET","HEAD","OPTIONS"].includes(req.method))return next();
 const token=req.get("x-csrf-token");
 if(!token || token!==req.session.csrfToken)return res.status(403).json({error:"Security token expired. Refresh the page and try again."});
 next();
}
app.use("/api",csrf);
app.get("/api/csrf",(req,res)=>{req.session.csrfToken ||= crypto.randomBytes(32).toString("hex");res.json({token:req.session.csrfToken});});
app.get("/api/config",(_req,res)=>res.json({aiReady:Boolean(openai),adultOnly:true}));
app.get("/api/health",(_req,res)=>res.json({ok:true}));

app.post("/api/register",authLimiter,async(req,res)=>{
 try{
  const email=String(req.body.email||"").trim().toLowerCase();
  const name=String(req.body.displayName||"").trim().slice(0,40);
  const password=String(req.body.password||"");
  if(req.body.adultConfirm!=="yes")return res.status(400).json({error:"This photo-review service is for adults aged 18 or older only."});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!name||password.length<12)
   return res.status(400).json({error:"Enter a valid email, display name and password of at least 12 characters."});
  const hash=await bcrypt.hash(password,12);
  const info=db.prepare("INSERT INTO users(email,password_hash,display_name) VALUES(?,?,?)").run(email,hash,name);
  req.session.userId=Number(info.lastInsertRowid);
  res.json({user:{id:Number(info.lastInsertRowid),email,displayName:name}});
 }catch(e){if(String(e).includes("UNIQUE"))return res.status(409).json({error:"An account with that email already exists."});res.status(500).json({error:"Could not create account."});}
});
app.post("/api/login",authLimiter,async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(),password=String(req.body.password||"");
 const u=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!u||!(await bcrypt.compare(password,u.password_hash)))return res.status(401).json({error:"Email or password is incorrect."});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:"Could not start session."});req.session.userId=u.id;req.session.csrfToken=crypto.randomBytes(32).toString("hex");res.json({user:{id:u.id,email:u.email,displayName:u.display_name},csrfToken:req.session.csrfToken});});
});
app.post("/api/logout",requireAuth,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",requireAuth,(req,res)=>{const u=db.prepare("SELECT id,email,display_name FROM users WHERE id=?").get(req.session.userId);res.json({user:{id:u.id,email:u.email,displayName:u.display_name}});});
app.patch("/api/profile",requireAuth,(req,res)=>{
 const name=String(req.body.displayName||"").trim().slice(0,40);
 if(!name)return res.status(400).json({error:"Display name cannot be empty."});
 db.prepare("UPDATE users SET display_name=? WHERE id=?").run(name,req.session.userId);
 res.json({displayName:name});
});
app.get("/api/reports",requireAuth,(req,res)=>res.json({reports:db.prepare("SELECT id,title,saved_at FROM reports WHERE user_id=? ORDER BY id DESC LIMIT 50").all(req.session.userId)}));
app.get("/api/reports/:id",requireAuth,(req,res)=>{
 const row=db.prepare("SELECT id,title,report_json,saved_at FROM reports WHERE id=? AND user_id=?").get(Number(req.params.id),req.session.userId);
 if(!row)return res.status(404).json({error:"Report not found."});
 res.json({report:JSON.parse(row.report_json),title:row.title,savedAt:row.saved_at});
});
app.post("/api/reports",requireAuth,(req,res)=>{
 if(req.body.saveConsent!=="yes")return res.status(400).json({error:"Confirm that you want to save this report."});
 if(!req.body.report||typeof req.body.report!=="object")return res.status(400).json({error:"Invalid report."});
 const info=db.prepare("INSERT INTO reports(user_id,title,report_json) VALUES(?,?,?)").run(req.session.userId,String(req.body.title||"Care report").slice(0,80),JSON.stringify(req.body.report));
 res.json({id:Number(info.lastInsertRowid)});
});
app.delete("/api/reports/:id",requireAuth,(req,res)=>{db.prepare("DELETE FROM reports WHERE id=? AND user_id=?").run(Number(req.params.id),req.session.userId);res.json({ok:true});});
app.delete("/api/account",requireAuth,(req,res)=>{
 db.prepare("DELETE FROM users WHERE id=?").run(req.session.userId);
 req.session.destroy(()=>res.json({ok:true}));
});
app.get("/api/everyday-care",(_req,res)=>res.json({items:products}));

app.post("/api/care-review",aiLimiter,upload.single("photo"),async(req,res)=>{
 try{
  if(!openai)return res.status(503).json({error:"AI is not configured on the server yet."});
  if(req.body.adultConfirm!=="yes")return res.status(403).json({error:"This photo-review service is for adults aged 18 or older only."});
  if(req.body.photoConsent!=="yes")return res.status(400).json({error:"Photo-processing consent is required."});
  if(!req.file)return res.status(400).json({error:"Choose a JPG, PNG or WEBP photo under 5 MB."});
  const topics=String(req.body.topics||"general").split(",").filter(x=>["skin","brows","lips","hair","general"].includes(x));
  const image=`data:${req.file.mimetype};base64,${req.file.buffer.toString("base64")}`;
  const result=await openai.responses.create({model:process.env.OPENAI_MODEL||"gpt-4.1-mini",input:[{role:"user",content:[
   {type:"input_text",text:`Create a respectful, non-medical grooming and self-care note based only on visible details. Topics: ${topics.join(",")||"general"}.
Do not score attractiveness, rank the person, use "true Adam/Eve", compare to beauty ideals, infer age/gender/identity/ethnicity/personality/health, or diagnose any condition. Never advise changing bone structure, jaw exercises, forceful chewing, procedures, restrictive routines, or unverified DIY remedies. Mention that lighting, angle and image quality can distort what is visible. Give only gentle, optional, low-cost suggestions using ordinary household or grocery-store items. No shopping pressure. If uncertain, say so. Output valid JSON with keys summary (string), observations (array of {area, visible_note, optional_tip}), routine (array of strings), limitations (string).`},
   {type:"input_image",image_url:image,detail:"low"}
  ]}]});
  let report;
  try{report=JSON.parse((result.output_text||"").replace(/^```(?:json)?\s*/i,"").replace(/\s*```$/,""));}
  catch{report={summary:"A structured report could not be created. Please try again.",observations:[],routine:[],limitations:"The AI response was not valid report data."};}
  res.json({report});
 }catch(e){console.error("AI review error:",e?.message||e);res.status(500).json({error:"The AI review could not be completed. Try again later."});}
});
app.use((err,_req,res,_next)=>{if(err instanceof multer.MulterError)return res.status(400).json({error:"Image upload failed. Check that the image is under 5 MB."});console.error(err);res.status(500).json({error:"Unexpected server error."});});
const port=process.env.PORT||3000;
app.listen(port,"0.0.0.0",()=>console.log(`RATING YOUR FACE running on port ${port}`));
