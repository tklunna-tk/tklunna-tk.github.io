const $=s=>document.querySelector(s)
const data=await fetch('./news.json',{cache:'no-store'}).then(r=>r.json())
const ranked=data.items.slice().sort((a,b)=>b.priorityScore-a.priorityScore)
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const date=(value,full=false)=>new Date(value).toLocaleString('en-CA',{timeZone:'America/Toronto',month:'short',day:'numeric',...(full?{year:'numeric',hour:'numeric',minute:'2-digit',timeZoneName:'short'}:{})})
const toronto=new Intl.DateTimeFormat('en-CA',{
  timeZone:'America/Toronto',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',hourCycle:'h23'
})
function localTime(ms){
  const {year,month,day,hour}=Object.fromEntries(toronto.formatToParts(ms).map(p=>[p.type,p.value]))
  return {day:year+month+day,hour:Number(hour)}
}
function staleEdition(generatedAt,now){
  const ms=Date.parse(generatedAt)
  if(!Number.isFinite(ms)||ms>now) return true
  const edition=localTime(ms),today=localTime(now)
  // Before the 08:00 deadline, yesterday's edition is still valid.
  const due=today.hour<8?localTime(now-12*3600000).day:today.day
  return edition.day<due || (edition.day===due && edition.hour<7)
}
function updateStamp(){
  const stamp=$('#stamp')
  const stale=staleEdition(data.generatedAt,Date.now())
  stamp.classList.toggle('stale',stale)
  stamp.textContent=(stale?'Older edition · Reload to check for updates · ':'Updated · ')+date(data.generatedAt,true)
}
updateStamp()
setInterval(updateStamp,60000)
const topics=['All','Cybersecurity','AI','Cloud','Vulnerabilities','Threat intel','Privacy','Regulation','IT']
const category=x=>topics[1+['Cybersecurity','Artificial Intelligence','Cloud Security','Vulnerabilities and Exploits','Threat Intelligence','Data Privacy','Regulatory and Compliance Updates','Information Technology'].indexOf(x.category)]
const badge=x=>`<em class="${esc(x.severity)}">${esc(x.severity)}</em>`
const meta=x=>esc(x.source)+' &nbsp;·&nbsp; '+date(x.publishedAt)
function row(x,full=false){
 return `<button class="story" data-id="${esc(x.id)}"><span class="meta">${full?badge(x)+category(x)+' &nbsp; · &nbsp; ':''}${meta(x)}</span>${esc(x.title)}</button>`
}
const features=ranked.filter((x,i)=>ranked.findIndex(y=>y.source===x.source)===i).slice(0,4)
const artwork=['stack','database','edge','code']
const designs=Object.fromEntries(features.map((x,i)=>{
 const label=/mongoDB|database|postgres|mysql/i.test(x.title)?'Database security':
 /edge device|firewall|router|network/i.test(x.title)?'Network security':
 /node[.]js|code execution|library|npm/i.test(x.title)?'Application security':category(x)
 return [x.id,[artwork[i],i===0?'Lead story':label]]
}))
$('.grid').innerHTML=features.map(x=>{
 const [art,label]=designs[x.id]||['stack',category(x)]
 return `<article class="${art}"><img alt="" src="./${art}.svg"><div>${badge(x)}<small>${label}</small></div><h2>${esc(x.title)}</h2><p>${meta(x)}</p><button data-id="${esc(x.id)}">Read briefing &nbsp; →</button></article>`
}).join('')

function breakdown(get){
 const counts=new Map()
 for(const item of data.items){
  const key=get(item)
  counts.set(key,(counts.get(key)||0)+1)
 }
 return [...counts].sort((a,b)=>b[1]-a[1])
}
function bars(title,key,values){
 const max=values[0][1]
 return `<section><h3>${title}</h3>${values.slice(0,4).map(([name,n])=>
  `<button class="bar" data-${key}="${esc(name)}"><span>${esc(name)}</span><b>${n}</b><i style="--width:${100*n/max}%"></i></button>`).join('')}</section>`
}
const levels=['Critical','High','Medium','Low']
const colors=['#ce4051','#ef953c','#287cb6','#a0c7dc']
let end=0
const legend=levels.map((name,i)=>{
 const n=data.items.filter(x=>x.severity===name.toLowerCase()).length
 const start=end
 end+=360*n/data.items.length
 return {stop:`${colors[i]} ${start}deg ${end}deg`,html:`<button data-level="${name}"><i style="background:${colors[i]}"></i>${name}<b>${n}</b></button>`}
})
$('#charts').innerHTML=`<section><h3>Story severity</h3><div class="distribution"><div class="ring" style="background:conic-gradient(${legend.map(x=>x.stop).join(',')})"><div><b>${data.items.length}</b>stories</div></div><div>${legend.map(x=>x.html).join('')}</div></div></section>`+
 bars('Top topics','topic',breakdown(category))+bars('Top publishers','source',breakdown(x=>x.source))
let source=''
$('#charts').onclick=e=>{
 const entry=e.target.closest('button')
 if(!entry)return
 reset()
 source=entry.dataset.source||''
 topic=entry.dataset.topic||'All'
 $('#risk').value=entry.dataset.level||''
 render()
 $('#feed').scrollIntoView()
 $('#reset').focus({preventScroll:true})
}
$('#topics').innerHTML=topics.map(t=>`<button>${t}</button>`).join('')
let topic='All',only=false,limit=10,current
const saved=new Set(JSON.parse(localStorage.getItem('tkl-saved')||'[]'))
function render(){
 const q=$('input').value.toLowerCase().trim()
 $('#publisher').textContent=source
 const items=data.items.filter(x=>(!source||source===x.source)&&(!only||saved.has(x.id))&&(topic==='All'||category(x)===topic)&&(!$('#risk').value||x.severity===$('#risk').value.toLowerCase())&&[x.title,x.source,x.summary,...x.cves].join(' ').toLowerCase().includes(q))
 items.sort((a,b)=>$('#order').selectedIndex?b.priorityScore-a.priorityScore:Date.parse(b.publishedAt)-Date.parse(a.publishedAt))
 $('#saved').textContent='Saved ('+saved.size+')'
 $('#saved').setAttribute('aria-pressed',only)
 for(const el of $('#topics').children)el.setAttribute('aria-pressed',el.textContent===topic)
 const sources=new Set(items.map(x=>x.source)).size
 $('#count').textContent=items.length+' '+(only?'saved ':'')+(items.length===1?'story':'stories')+' from '+sources+(sources===1?' source':' sources')
 $('#stories').innerHTML=items.slice(0,limit).map(x=>row(x,true)).join('')||'<p>No stories here. Clear filters or save a story from its briefing.</p>'
 $('#more').hidden=items.length<=limit
}
const modal=$('dialog')
function openStory(x){
 if(!x)return
 current=x
 $('#reader').innerHTML=`${designs[x.id]?`<div class="cover ${designs[x.id][0]}"><img alt="" src="./${designs[x.id][0]}.svg"></div>`:''}${badge(x)} <small>${category(x)}</small><h2>${esc(x.title)}</h2><div class="meta">${meta(x)} · Automated ranking</div><p>${esc(x.excerpt||x.summary)}</p><h3>Operational impact</h3><p>${esc(x.impact)}</p>${x.cves.map(c=>`<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}" target="_blank" rel="noopener">${esc(c)} ↗</a>`).join('')}<div>${/^https?:\/\//i.test(x.link)?`<a href="${esc(x.link)}" target="_blank" rel="noopener">Read original at ${esc(x.source)} ↗</a>`:''}</div>`
 $('#save').textContent=saved.has(x.id)?'Remove from saved':'Save story'
 modal.showModal()
}
modal.onclose=()=>history.replaceState(null,'',location.pathname)
document.addEventListener('click',e=>{
 const id=e.target.closest('[data-id]')?.dataset.id
 if(id)openStory(ranked.find(x=>x.id===id))
})
$('#save').onclick=()=>{
 if(saved.has(current.id))saved.delete(current.id)
 else saved.add(current.id)
 localStorage.setItem('tkl-saved',JSON.stringify([...saved]))
 $('#save').textContent=saved.has(current.id)?'Remove from saved':'Save story'
 render()
}
function reset(keep=false){
 source='';only=keep;topic='All';$('input').value='';$('#risk').selectedIndex=$('#order').selectedIndex=0;limit=10;render()
}
$('#saved').onclick=()=>{reset(!only);$('#feed').scrollIntoView()}
$('#reset').onclick=()=>reset()
$('#topics').onclick=e=>{if(e.target.matches('button')){topic=e.target.textContent;limit=10;render()}}
for(const el of document.querySelectorAll('input,select'))el.oninput=()=>{limit=10;render()}
$('#more').onclick=()=>{limit+=10;render()}
render()
openStory(ranked.find(x=>x.id===location.hash.slice(1)))
