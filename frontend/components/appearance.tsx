"use client";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Moon, Sun, Check } from "lucide-react";
type Theme = "light" | "dark";
const AppearanceContext=createContext({theme:"light" as Theme,setTheme:(_theme:Theme)=>{}});
export function AppearanceProvider({children}:{children:ReactNode}) {
  const [theme,updateTheme]=useState<Theme>("light");
  useEffect(()=>{updateTheme(document.documentElement.dataset.theme==="dark"?"dark":"light");},[]);
  function setTheme(value:Theme){document.documentElement.dataset.theme=value;updateTheme(value);try{localStorage.setItem("pentest-appearance",value);}catch{}}
  return <AppearanceContext.Provider value={{theme,setTheme}}>{children}</AppearanceContext.Provider>;
}
export function ThemeToggle(){const {theme,setTheme}=useContext(AppearanceContext);return <button type="button" className="appearance-switch" onClick={()=>setTheme(theme==="dark"?"light":"dark")} aria-label={theme==="dark"?"Switch to light mode":"Switch to dark mode"}>{theme==="dark"?<Sun size={17}/>:<Moon size={17}/>}<span>{theme==="dark"?"Light mode":"Dark mode"}</span><kbd>Appearance</kbd></button>;}
export function AppearanceSettings(){const {theme,setTheme}=useContext(AppearanceContext);return <section className="panel appearance-settings"><div className="eyebrow">APPEARANCE</div><h2>Make the workspace yours</h2><p>Choose a comfortable display. Your preference is saved on this device.</p><div className="appearance-options" role="group" aria-label="Workspace appearance">{(["light","dark"] as const).map(value=><button type="button" key={value} aria-pressed={theme===value} className={`appearance-option ${value}`} onClick={()=>setTheme(value)}><span className="appearance-sample"><i/><span><i/><i/><i/></span></span><b>{value==="light"?"Warm light":"Carbon dark"}{theme===value&&<Check size={16}/>}</b><small>{value==="light"?"Stone surfaces, crisp text":"Soft charcoal, reduced glare"}</small></button>)}</div></section>;}
