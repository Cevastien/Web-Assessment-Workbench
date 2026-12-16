"use client";
import { useState } from "react";
import styles from "./monitoring-charts.module.css";

type Point = { date: string; requests: number; login_failures?: number };
const outcomes = [
  ["open", "Open", "var(--warn)"], ["in_review", "In review", "var(--accent)"],
  ["confirmed", "Confirmed", "var(--err)"], ["false_positive", "False positive", "var(--text-muted)"],
  ["resolved", "Resolved", "var(--ok)"],
] as const;
export function MonitoringCharts({ timeline, statuses }: { timeline: Point[]; statuses: Record<string, number> }) {
  const [selected, setSelected] = useState<number | null>(null);
  const [activeOutcome, setActiveOutcome] = useState<string | null>(null);
  const chart = { width: 800, height: 280, left: 52, right: 20, top: 18, bottom: 46 };
  const plotWidth = chart.width - chart.left - chart.right;
  const plotHeight = chart.height - chart.top - chart.bottom;
  const maximum = Math.max(1, ...timeline.map(point => Math.max(point.requests, point.login_failures ?? 0)));
  const step = Math.max(1, Math.ceil(maximum / 4));
  const top = step * 4;
  const x = (index: number) => chart.left + (index + .5) * plotWidth / Math.max(1,timeline.length);
  const y = (value: number) => chart.top + plotHeight * (1 - value / top);
  const date = (value: string) => new Date(value + "T00:00:00Z").toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
  const current = selected === null ? timeline.at(-1) : timeline[selected];
  const totalAlerts = outcomes.reduce((sum, [key]) => sum + (statuses[key] ?? 0), 0);
  const selectedOutcome = outcomes.find(([key]) => key === activeOutcome);
  let offset = 0;
  const circumference = 2 * Math.PI * 66;
  return <div className={styles.grid}>
    <section className={`wb-card ${styles.panel}`} aria-label="Request and login activity chart">
      <div className={styles.heading}><div><h2>Traffic & login activity</h2><p>Recorded events per day · UTC</p></div><span className={styles.live}>Live data · 15s refresh</span></div>
      <div className={styles.legend}><span><i style={{background:"var(--accent)"}}/>Requests</span><span><i style={{background:"var(--err)"}}/>Failed logins</span></div>
      <div className={styles.readout} aria-live="polite"><b>{current ? date(current.date) : "No events"}</b><span>{current?.requests ?? 0} requests</span><span>{current?.login_failures ?? 0} failed logins</span></div>
      <div className={styles.chartViewport}><svg viewBox={`0 0 ${chart.width} ${chart.height}`} className={styles.chart} role="group" aria-label="Daily event counts. Focus a day to inspect values.">
        {[0,1,2,3,4].map(tick=><g key={tick}><line x1={chart.left} x2={chart.width-chart.right} y1={y(tick*step)} y2={y(tick*step)} stroke="var(--border)" strokeDasharray={tick ? "3 5" : undefined}/><text x={chart.left-12} y={y(tick*step)+4} textAnchor="end">{tick*step}</text></g>)}
        {timeline.map((point,index)=><g key={point.date} tabIndex={0} role="button" aria-label={`${date(point.date)}: ${point.requests} requests, ${point.login_failures ?? 0} failed logins`} onMouseEnter={()=>setSelected(index)} onFocus={()=>setSelected(index)} onBlur={()=>setSelected(null)} onMouseLeave={()=>setSelected(null)} onKeyDown={event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();setSelected(index);}}}>
          <rect x={chart.left+index*plotWidth/timeline.length} y={chart.top} width={plotWidth/timeline.length} height={plotHeight} fill={selected===index?"var(--surface-2)":"transparent"}/>
          <rect x={x(index)-Math.min(15,plotWidth/timeline.length*.28)} y={y(point.requests)} width={Math.min(30,plotWidth/timeline.length*.56)} height={plotHeight*(point.requests/top)} rx={3} fill="var(--accent)" opacity={selected===null||selected===index?1:.55}/>
          {(index % Math.max(1,Math.ceil(timeline.length/7))===0 || index===timeline.length-1)&&<text x={x(index)} y={chart.height-18} textAnchor="middle">{date(point.date)}</text>}
          <title>{point.date}: {point.requests} requests; {point.login_failures ?? 0} failed logins</title>
        </g>)}
        {timeline.length>0&&<polyline points={timeline.map((point,index)=>`${x(index)},${y(point.login_failures??0)}`).join(" ")} fill="none" stroke="var(--err)" strokeWidth={2.5} pointerEvents="none"/>}
        {timeline.map((point,index)=>(point.login_failures??0)>0&&<circle key={point.date} cx={x(index)} cy={y(point.login_failures??0)} r={4} fill="var(--err)" pointerEvents="none"/>)}
      </svg></div>
      {!timeline.some(point=>point.requests>0)&&<p className={styles.empty}>No traffic recorded in this period. Zero days stay on the baseline.</p>}
      <details className={styles.data}><summary>View chart data</summary><table><caption className="sr-only">Daily recorded events in UTC</caption><thead><tr><th>Date (UTC)</th><th>Requests</th><th>Failed logins</th></tr></thead><tbody>{timeline.map(point=><tr key={point.date}><td>{point.date}</td><td>{point.requests}</td><td>{point.login_failures??0}</td></tr>)}</tbody></table></details>
    </section>
    <section className={`wb-card ${styles.panel}`} aria-label="Alert review outcomes chart"><div className={styles.heading}><div><h2>Alert review outcomes</h2><p>Human review status · selected period</p></div></div>
      <div className={styles.donut}><svg viewBox="0 0 180 180" role="img" aria-label={`${totalAlerts} alerts. ${outcomes.map(([key,name])=>`${name}: ${statuses[key]??0}`).join(", ")}`}><circle cx={90} cy={90} r={66} fill="none" stroke="var(--border)" strokeWidth={16}/>{outcomes.map(([key,name,color])=>{const amount=statuses[key]??0;const length=totalAlerts?amount/totalAlerts*circumference:0;const start=offset;offset+=length;return <circle key={key} cx={90} cy={90} r={66} fill="none" stroke={color} strokeWidth={activeOutcome===key?20:16} strokeDasharray={`${length} ${circumference-length}`} strokeDashoffset={-start} transform="rotate(-90 90 90)" opacity={activeOutcome&&activeOutcome!==key ? .4 : 1}><title>{name}: {amount}</title></circle>;})}<text x={90} y={86} textAnchor="middle" className={styles.total}>{selectedOutcome?statuses[selectedOutcome[0]]??0:totalAlerts}</text><text x={90} y={109} textAnchor="middle" className={styles.totalLabel}>{selectedOutcome?.[1]??"total alerts"}</text></svg></div>
      <div className={styles.outcomes}>{outcomes.map(([key,name,color])=><button type="button" key={key} aria-pressed={activeOutcome===key} onMouseEnter={()=>setActiveOutcome(key)} onMouseLeave={()=>setActiveOutcome(null)} onFocus={()=>setActiveOutcome(key)} onBlur={()=>setActiveOutcome(null)} onClick={()=>setActiveOutcome(activeOutcome===key?null:key)}><i style={{background:color}}/><span>{name}</span><b>{statuses[key]??0}</b></button>)}</div>
      {!totalAlerts&&<p className={styles.empty}>No alerts recorded. A quiet chart does not establish that a website is secure.</p>}
    </section>
  </div>;
}
