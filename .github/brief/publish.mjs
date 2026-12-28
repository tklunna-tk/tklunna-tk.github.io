import {refreshNewsData} from './scripts/fetch-news.mjs'
import {readFile, writeFile, rename, mkdir} from 'node:fs/promises'
import {fileURLToPath} from 'node:url'
import {DEFAULT_OUTPUT_PATH} from './scripts/fetch-news.mjs'
import {dirname} from 'node:path'

await mkdir(dirname(DEFAULT_OUTPUT_PATH), {recursive:true})
const {payload,preserved}=await refreshNewsData()
if(preserved || !payload.items.length || payload.sourceHealth.filter(s=>s.itemCount>0).length<9 ||
   new Set(payload.items.map(x=>x.source)).size<4) throw Error('Insufficient coverage. Keep previous edition.')
await import('./scripts/validate-data.mjs')
const target=fileURLToPath(new URL('../../news/news.json',import.meta.url))
const previous=JSON.parse(await readFile(target,'utf8'))
if(Date.parse(previous.generatedAt)>=Date.parse(payload.generatedAt)) throw Error('Edition is not newer')
const items=payload.items.map(({excerpt,...item})=>item)
const edition={generatedAt:payload.generatedAt,items}
await writeFile(target+'.tmp',JSON.stringify(edition,null,2)+'\n')
await rename(target+'.tmp',target)
