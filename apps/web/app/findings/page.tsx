"use client";
import { apiFetch } from "../_product/client";
import { useEffect, useState } from "react";
const base = process.env.NEXT_PUBLIC_API || "/backend";
const path = {events:"/incidents", rules:"/rules", incidents:"/incidents", findings:"/findings"}["findings"];
export default function P() {
  const [d, setD] = useState<any>(null);
  useEffect(() => { apiFetch(base + path).then(r => r.json()).then(setD).catch(e => setD({error: String(e)})); }, []);
  return (<main><h1 style={{textTransform:'capitalize'}}>findings</h1><pre tabIndex={0}>{JSON.stringify(d, null, 2)}</pre></main>);
}
