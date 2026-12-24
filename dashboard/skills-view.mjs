import {ConfirmAction} from './ui.mjs';
import {formatAge} from './form-tools.mjs';
// Agent skills: runbooks that agents read before they act. Everyone signed in reads them; the owner uploads and deletes.
const slugPattern=/^[a-z0-9][a-z0-9-]{0,63}$/;
// The server refuses hidden files, so .DS_Store and .git never leave the browser.
const hidden=path=>path.split('/').some(part=>part.startsWith('.'));
export function createSkillsView({request,node,table,action,show}){
 const $=s=>document.querySelector(s),form=$('#skill-form');
 let manage=false;
 async function open(slug){
  const {skill}=await request('skills/'+encodeURIComponent(slug)),files=$('#skill-files');
  $('#skill-inspector').hidden=false;$('#skill-name').textContent=skill.name;
  const facts=$('#skill-facts');facts.replaceChildren();
  for(const [term,value] of [['Slug',skill.slug],['Category',skill.category],['Systems',skill.systems.join(', ') || '—'],['Checksum',skill.checksum.slice(0,12)]]){facts.append(node('dt',term),node('dd',value));}
  files.replaceChildren();
  for(const file of skill.files){const item=node('details'),summary=node('summary',file.path),pre=node('pre',file.content);item.open=file.path==='SKILL.md';item.append(summary,pre);files.append(item);}
  $('#skill-inspector').scrollIntoView({block:'nearest'});
 }
 async function load(){
  const data=await request('skills');manage=data.can_manage;
  $('#skill-off').hidden=data.enabled;$('#skill-upload').hidden=!manage;
  table('#skill-list',['Skill','Category','Files','Updated',''],data.skills.map(skill=>{
   const name=node('div'),open_=action(skill.name,()=>open(skill.slug));open_.className='text-button monitor-link';name.append(open_);if(skill.description)name.append(node('p',skill.description));
   const controls=node('div',undefined,{class:'actions'});controls.append(action('Read',()=>open(skill.slug)));
   if(manage)controls.append(ConfirmAction({label:'Delete',icon:'trash',message:`Delete ${skill.name}? Agents can no longer read it.`,confirmLabel:'Delete',onConfirm:async()=>{
    await request('skills/'+encodeURIComponent(skill.slug),{method:'DELETE'});if($('#skill-name').textContent===skill.name)$('#skill-inspector').hidden=true;show('Skill deleted.');await load();}}));
   return [name,skill.category,String(skill.files_count),node('time',formatAge(skill.updated_at),{datetime:skill.updated_at,title:new Date(skill.updated_at).toLocaleString()}),controls];
  }));
 }
 // A chosen folder becomes the skill. Its own name is the default slug, and its files keep their paths inside it.
 form.elements.folder.addEventListener('change',()=>{const first=form.elements.folder.files[0]?.webkitRelativePath.split('/')[0]?.toLowerCase();if(first&&!form.elements.slug.value&&slugPattern.test(first))form.elements.slug.value=first;});
 form.addEventListener('submit',async event=>{event.preventDefault();const f=form.elements,button=form.querySelector('button[type=submit]');
  try{
   const slug=f.slug.value.trim();if(!slugPattern.test(slug))throw new Error('The slug has 1 to 64 characters: a-z, 0-9 and "-", starting with a letter or digit.');
   const files=[];
   for(const file of f.folder.files){const path=file.webkitRelativePath.split('/').slice(1).join('/') || file.name;if(!hidden(path))files.push({path,content:await file.text()});}
   if(f.markdown.value.trim())files.push({path:'SKILL.md',content:f.markdown.value.replace(/\r\n/g,'\n')});
   if(!files.length)throw new Error('Choose a skill folder or paste a SKILL.md file.');
   button.disabled=true;await request('skills/'+encodeURIComponent(slug),{method:'PUT',body:{files}});
   form.reset();show(`Skill ${slug} uploaded.`,false,form);await load();await open(slug);
  }catch(error){show(error.message,true,form);}finally{button.disabled=false;}
 });
 $('#close-skill').addEventListener('click',()=>{$('#skill-inspector').hidden=true;});
 return {load};
}
