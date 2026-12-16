"use client";

import { useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Download, Search } from "lucide-react";
import { WorkbenchSelect } from "./workbench-select";
import styles from "./traffic-events.module.css";

type TrafficEvent = { id:string; source:string; source_ip:string; address_trust:string; path:string; method:string; status_code:number; event_type:string; observed_at:string };
type Page = { items:TrafficEvent[]; total:number; page:number; page_size:number; total_pages:number };
const eventLabel = (event:string) => ({login_success:"Login successful",login_failed:"Login failed",http_request:"Website request",navigation:"Page visit"}[event] ?? event.replaceAll("_"," "));

export function TrafficEvents({ source, days, refresh }: { source:string; days:string; refresh:number }) {
  const [query,setQuery]=useState("");
  const [search,setSearch]=useState("");
  const [kind,setKind]=useState("all");
  const [page,setPage]=useState(1);
  const [pageSize,setPageSize]=useState("10");
  const [result,setResult]=useState<Page|null>(null);
  const [loading,setLoading]=useState(true);
  const [error,setError]=useState("");
  useEffect(()=>{setPage(1);setResult(null);},[source,days]);
  useEffect(()=>{const timer=setTimeout(()=>{setSearch(query.trim());setPage(1);},200);return()=>clearTimeout(timer);},[query]);
  useEffect(()=>{
    const controller=new AbortController();let disposed=false;
    async function load(background=false){
      if(!background)setLoading(true);
      try {
        const params=new URLSearchParams({days,source,page:String(page),page_size:pageSize,q:search,kind});
        const response=await fetch(`/backend/monitoring/events?${params}`,{signal:controller.signal,cache:"no-store"});
        if(response.status===401){window.dispatchEvent(new Event("assessment-session-expired"));return;}
        if(!response.ok)throw new Error("Event history could not be loaded. Refresh to try again.");
        const data:Page=await response.json();
        if(!disposed){setResult(data);setError("");setLoading(false);if(data.page!==page)setPage(data.page);}
      }catch(error){if(!disposed){setError(error instanceof Error?error.message:"Event history unavailable.");setLoading(false);}}
    }
    void load();
    // Keep older pages stable while reviewing. The Refresh control always reloads them.
    const timer=page===1&&!search?setInterval(()=>void load(true),15000):null;
    return()=>{disposed=true;controller.abort();if(timer)clearInterval(timer);};
  },[source,days,search,kind,page,pageSize,refresh]);
  const current=result?.page??1;
  const total=result?.total??0;
  const first=total?(current-1)*Number(pageSize)+1:0;
  const last=total?Math.min(current*Number(pageSize),total):0;
  function exportPage(){
    if(!result)return;
    const row=(values:unknown[])=>values.map(value=>'"'+String(value??"").replace(/^[\s]*[=+@-]/,"'").replaceAll('"','""')+'"').join(",");
    const csv=[row(["Time (UTC)","Event","Source","Reported address","Address trust","Method","Path","Outcome"]),...result.items.map(item=>row([item.observed_at,eventLabel(item.event_type),item.source,item.source_ip,item.address_trust,item.method,item.path,item.status_code||"Received"]))].join("\r\n");
    const url=URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));const link=document.createElement("a");link.href=url;link.download=`traffic-events-page-${current}.csv`;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  return <section className={`wb-card ${styles.root}`} aria-labelledby="traffic-history-title" aria-busy={loading}>
    <div className={styles.heading}><div><h2 id="traffic-history-title">Traffic & login history</h2><p>Recorded events, newest first. Times use your browser’s local timezone.</p></div><button className="secondary" type="button" onClick={exportPage} disabled={loading||!result?.items.length}><Download size={15}/>Export page CSV</button></div>
    <div className={styles.controls}>
      <label className={styles.search}><span>Search events</span><div><Search size={16} aria-hidden="true"/><input type="search" aria-label="Search recorded traffic" placeholder="Search event, address, path or status…" maxLength={200} value={query} onChange={event=>setQuery(event.target.value)}/></div></label>
      <label className={styles.filter}><span>Event type</span><WorkbenchSelect aria-label="Traffic event type" value={kind} onValueChange={value=>{setKind(value);setPage(1);}}><option value="all">All events</option><option value="login">Login events</option><option value="request">Website requests</option></WorkbenchSelect></label>
    </div>
    {error&&<p role="alert" className={styles.error}>{error}</p>}
    <div className={styles.tableWrap}>
      <table className={styles.table}><caption className="sr-only">Paginated recorded traffic and login events</caption><thead><tr><th scope="col">Time</th><th scope="col">Event</th><th scope="col">Source</th><th scope="col">Reported address</th><th scope="col">Request</th><th scope="col">Outcome</th></tr></thead><tbody>
        {!error&&result?.items.map(item=><tr key={item.id}><td><time dateTime={item.observed_at}>{new Date(item.observed_at).toLocaleDateString(undefined,{month:"short",day:"numeric",year:"numeric"})}<small>{new Date(item.observed_at).toLocaleTimeString(undefined,{hour:"2-digit",minute:"2-digit",second:"2-digit"})}</small></time></td><td><span className={styles.event} data-kind={item.event_type}>{eventLabel(item.event_type)}</span></td><td>{item.source==="workbench"?"Workbench":"Gym website"}</td><td><code>{item.source_ip}</code><small>{item.address_trust==="direct-peer"?"Direct connection":item.address_trust==="forwarded-unverified"?"Unverified proxy header":"Unverified source"}</small></td><td className={styles.request}><span>{item.method}</span><code title={item.path}>{item.path}</code></td><td><span className={styles.outcome} data-tone={!item.status_code?"neutral":item.status_code<400?"success":item.status_code<500?"warning":"error"}>{item.status_code||"Received"}</span></td></tr>)}
        {!error&&!result?.items.length&&<tr><td colSpan={6} className={styles.empty}>{loading?"Loading event history…":search||kind!=="all"?"No events match these filters.":"No events recorded for this source and period."}</td></tr>}
      </tbody></table>
    </div>
    <div className={styles.pagination} aria-label="Traffic event pagination">
      <div className={styles.summary}><span role="status" aria-live="polite">{loading?"Updating…":`Showing ${first}–${last} of ${total.toLocaleString()} events`}</span><label>Rows per page<WorkbenchSelect aria-label="Traffic rows per page" value={pageSize} disabled={loading} onValueChange={value=>{setPageSize(value);setPage(1);}}>{[10,25,50,100].map(size=><option key={size} value={size}>{size}</option>)}</WorkbenchSelect></label></div>
      <div className={styles.pages}><button type="button" aria-label="Previous event page" disabled={loading||current<=1} onClick={()=>setPage(current-1)}><ChevronLeft size={16}/>Previous</button><span>Page {current} of {result?.total_pages??1}</span><button type="button" aria-label="Next event page" disabled={loading||current>=(result?.total_pages??1)} onClick={()=>setPage(current+1)}>Next<ChevronRight size={16}/></button></div>
    </div>
    <p className={styles.note}>Request data is retained for 30 days. “Received” means the source did not supply a response outcome.{page>1||search?" Auto-refresh is paused while reviewing older or searched events.":" This page refreshes every 15 seconds."}</p>
  </section>;
}
