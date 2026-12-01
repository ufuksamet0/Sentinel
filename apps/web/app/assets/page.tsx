'use client';
import ActionForm from '../_product/ActionForm';
export default function Page(){return <section><h1>Authorized assets</h1><p>Enroll only assets you control. Enrollment tokens are shown once in the result; keep them private.</p>
<ActionForm title="Enroll asset" path="/assets/enroll" fields={[{name:'name',label:'Asset name'},{name:'owner',label:'Responsible person'}]}/>
<ActionForm title="Register log source" path="/sources" fields={[{name:'asset_id',label:'Asset',source:'/assets'}]}/>
<ActionForm title="Bind a runtime container" description="The container must carry sentinel.asset=ASSET_ID. The adapter supports process pause and resume." path={v=>'/assets/'+v.asset+'/runtime'} fields={[{name:'asset',label:'Asset',source:'/assets'},{name:'container',label:'Container name or ID'}]} transform={v=>({container:v.container})}/>
<ActionForm title="Scan authorized files" description="The path must be inside the installation’s configured scan root." path="/scans" fields={[{name:'target',label:'Asset',source:'/assets'},{name:'backend',label:'Scanner',options:['gitleaks','trivy']},{name:'path',label:'Path inside scan root',initial:'.'}]}/>
</section>;}
