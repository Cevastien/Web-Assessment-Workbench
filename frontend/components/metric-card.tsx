import type { ReactNode } from "react";

type Props = { label:string; value:ReactNode; description?:ReactNode; icon:ReactNode; className?:string; active?:boolean; severity?:string; onClick?:()=>void };
/** Shared workspace statistic card: the same structure for summaries and scan filters. */
export function MetricCard({label,value,description,icon,className="",active,severity,onClick}:Props) {
  const content=<><div>{icon}{label}</div><strong>{value}</strong>{description!=null&&<small>{description}</small>}</>;
  const props={className:`stat ${className}`,"data-active":active,"data-severity":severity};
  return onClick?<button type="button" {...props} onClick={onClick}>{content}</button>:<article {...props}>{content}</article>;
}
