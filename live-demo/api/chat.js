// Groq proxy: key only from env GROQ_API_KEY, never in code. Fallback demo mode if missing/fails.
export default async function handler(req,res){
 if(req.method!=="POST") return res.status(405).json({error:"POST only"});
 const msg=(req.body&&req.body.message||"").toString().slice(0,500);
 const key=process.env.GROQ_API_KEY;
 const fallback={reply:"Demo mode: I hear you. Take a slow breath. (Add GROQ_API_KEY in Vercel env for live AI replies.)",mode:"demo"};
 if(!key) return res.status(200).json(fallback);
 try{
  const r=await fetch("https://api.groq.com/openai/v1/chat/completions",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+key},body:JSON.stringify({model:process.env.GROQ_MODEL||"llama-3.3-70b-versatile",messages:[{role:"system",content:"You are Niva, a calm supportive wellness companion. Not a medical professional."},{role:"user",content:msg}],temperature:0.6,max_tokens:300})});
  if(!r.ok) return res.status(200).json({...fallback,note:"Groq error "+r.status});
  const d=await r.json();
  return res.status(200).json({reply:d.choices?.[0]?.message?.content||fallback.reply,mode:"groq"});
 }catch(e){ return res.status(200).json(fallback); }
}
