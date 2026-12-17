"use client";
import { DropdownMenu } from "radix-ui";
import { useState } from "react";
import { Download, LoaderCircle } from "lucide-react";

export function ReportExport({scanId, format="pdf", className="secondary",menuItem=false,disabled=false}:{scanId:string;format?:"pdf"|"html";className?:string;menuItem?:boolean;disabled?:boolean}) {
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  async function download() {
    if(busy || disabled)return;
    setBusy(true);setError("");
    try {
      const response=await fetch(`/backend/reports/${encodeURIComponent(scanId)}${format==="pdf"?"/pdf":""}?exported=${Date.now()}`,{cache:"no-store",credentials:"same-origin"});
      if(response.status===401)window.dispatchEvent(new Event("assessment-session-expired"));
      if(!response.ok)throw new Error("Report could not be generated. Please try again.");
      const blob=await response.blob();
      const url=URL.createObjectURL(blob);
      const link=document.createElement("a");
      link.href=url;link.download=`assessment-${scanId}-${new Date().toISOString().replace(/[:.]/g,"-")}.${format}`;
      document.body.appendChild(link);link.click();link.remove();
      window.setTimeout(()=>URL.revokeObjectURL(url),60000);
    } catch(cause) {setError(cause instanceof Error?cause.message:"Report export failed.");}
    finally {setBusy(false);}
  }
  const button=<button type="button" className={className} onClick={()=>void download()} disabled={busy || disabled} title={`Generate current ${format.toUpperCase()} for assessment ${scanId}`} aria-label={`Export latest ${format.toUpperCase()} for assessment ${scanId}`}>{busy?<LoaderCircle size={15}/>:<Download size={15}/>} {busy?"Generating…":`Export ${format.toUpperCase()}`}</button>;
  return <span className="report-export-control">{menuItem?<DropdownMenu.Item asChild>{button}</DropdownMenu.Item>:button}{error&&<small role="alert">{error}</small>}</span>;
}
