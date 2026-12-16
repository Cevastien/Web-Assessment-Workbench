"use client";
import { useEffect,useRef,useState } from "react";
import { Check,Copy,FileCode2,Sparkles } from "lucide-react";

export function CopyableCode({label,code,language="text",where,expected,filePath,recorded=false}:{label:string;code:string;language?:string;where?:string;expected?:string;filePath?:string|null;recorded?:boolean}) {
  const [copied,setCopied]=useState(false);const [error,setError]=useState("");const timer=useRef<ReturnType<typeof setTimeout>|null>(null);
  useEffect(()=>()=>{if(timer.current)clearTimeout(timer.current);},[]);
  async function copy(){try{await navigator.clipboard.writeText(code);setCopied(true);setError("");if(timer.current)clearTimeout(timer.current);timer.current=setTimeout(()=>setCopied(false),2000);}catch{setError("Copy was unavailable. Select the code below and copy it manually.");}}
  return <section className="copyable-code"><header><div><span className="code-origin">{recorded?<FileCode2 size={14} aria-hidden="true"/>:<Sparkles size={14} aria-hidden="true"/>}{recorded?"Recorded evidence":"AI example · verify before use"}</span><b>{label}</b></div><button type="button" className="secondary" aria-label={`Copy ${label}`} onClick={()=>void copy()}>{copied?<Check size={14}/>:<Copy size={14}/>}<span aria-live="polite">{copied?"Copied":"Copy code"}</span></button></header>{where&&<p>{where}</p>}{filePath&&<p className="code-file">Related matched file: <code>{filePath}</code></p>}<div className="code-language">{language}</div><pre tabIndex={0}><code>{code}</code></pre>{expected&&<p><b>Expected result:</b> {expected}</p>}{error&&<p role="status">{error}</p>}</section>;
}
