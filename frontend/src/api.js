export function readCookie(name,cookie=typeof document==='undefined'?'':document.cookie){
  const entry=cookie.split(';').map(c=>c.trim()).find(c=>c.startsWith(name+'='));
  return entry?decodeURIComponent(entry.slice(name.length+1)):'';
}
export class ApiError extends Error {constructor(status,message){super(message);this.status=status;}}
export async function api(path,{method='GET',body}={}){
  const headers={'Accept':'application/json','X-Sentinel-Client':'local-console'};
  if(body!==undefined)headers['Content-Type']='application/json';
  if(!['GET','HEAD'].includes(method))headers['X-CSRF-Token']=readCookie('sentinel_csrf');
  const response=await fetch('/api'+path,{method,headers,credentials:'same-origin',body:body===undefined?undefined:JSON.stringify(body)});
  const json=await response.json().catch(()=>({}));
  if(!response.ok){
    const detail=json.detail;
    throw new ApiError(response.status,Array.isArray(detail)?detail.map(e=>e.loc?.slice(1).join('.')+': '+e.msg).join('; '):detail||'Request failed ('+response.status+')');
  }
  return json;
}
export const human=s=>String(s??'').replaceAll('_',' ').replace(/\b\w/g,c=>c.toUpperCase());
export const dateTime=s=>s?new Intl.DateTimeFormat('en-GB',{dateStyle:'medium',timeStyle:'short',timeZone:'UTC'}).format(new Date(s))+' UTC':'—';
export const filterRows=(rows,search)=>!search.trim()?rows:rows.filter(row=>Object.values(row).some(v=>String(v??'').toLowerCase().includes(search.trim().toLowerCase())));
export const riskClass=n=>n>=80?'critical':n>=60?'high':n>=30?'medium':'low';
