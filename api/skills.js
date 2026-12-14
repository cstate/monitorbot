import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import YAML from 'yaml';
import {requireValue} from './errors.js';

// Agent skills: one folder per skill with a SKILL.md at its root, kept beside the private state.
export const skillLimits=Object.freeze({files:40,fileBytes:256*1024,totalBytes:1024*1024,depth:4,skills:200});
const slugPattern=/^[a-z0-9][a-z0-9-]{0,63}$/,categories=['incident','security','deploy','monitoring','general'];
const utf8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const bytewise=(a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path));

export const validSlug=slug=>typeof slug==='string'&&slugPattern.test(slug);
// Returns the reason a relative file path is refused, or null.
export function pathProblem(file){
  if(typeof file!=='string'||!file)return 'File path is empty.';
  if(!/^[A-Za-z0-9._\/-]+$/.test(file))return `File path "${file.slice(0,80)}" uses characters outside A-Z a-z 0-9 . _ / -.`;
  const parts=file.split('/');
  if(file.startsWith('/')||parts.includes('')||parts.includes('..'))return `File path "${file}" must be relative, without "..", "//" or a leading or trailing "/".`;
  if(parts.some(part=>part.startsWith('.')))return `File path "${file}" is hidden. Hidden files are not accepted.`;
  if(parts.length>skillLimits.depth)return `File path "${file}" is deeper than ${skillLimits.depth} levels.`;
  return null;
}
// sha256 over path NUL content NUL for each file, files sorted by path in byte order.
export function skillChecksum(files){
  const hash=createHash('sha256');
  for(const file of [...files].sort(bytewise))hash.update(file.path).update('\0').update(file.content).update('\0');
  return hash.digest('hex');
}
// Tolerant frontmatter reader: YAML first, then plain "key: value" lines when the YAML is not valid.
export function parseFrontmatter(text){
  const match=/^﻿?---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(text);
  if(!match)return {};
  try{const parsed=YAML.parse(match[1]);if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed))return parsed;}catch{}
  const result={};let nested=null;
  for(const line of match[1].split(/\r?\n/)){
    const entry=/^(\s*)([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);if(!entry)continue;
    const value=entry[3].trim().replace(/^(["'])(.*)\1$/,'$2');
    if(!entry[1].length){nested=value?null:(result[entry[2]]={});if(value)result[entry[2]]=value;}
    else if(nested)nested[entry[2]]=value;
  }
  return result;
}
// Checks a file list against the file rules. Returns the reason it is refused, or null.
export function filesProblem(files){
  if(!Array.isArray(files)||files.length<1||files.length>skillLimits.files)return `A skill has 1 to ${skillLimits.files} files.`;
  const seen=new Set();let total=0;
  for(const file of files){
    if(!file||typeof file!=='object'||typeof file.content!=='string')return 'Each file needs a path and text content.';
    const problem=pathProblem(file.path);if(problem)return problem;
    const key=file.path.toLowerCase();
    if(seen.has(key))return `File path "${file.path}" is used twice.`;
    seen.add(key);
    if(!file.content.isWellFormed()||file.content.includes('\0'))return `File "${file.path}" is not UTF-8 text.`;
    const size=Buffer.byteLength(file.content);
    if(size>skillLimits.fileBytes)return `File "${file.path}" is larger than 256 KB.`;
    total+=size;
  }
  if(total>skillLimits.totalBytes)return 'The skill is larger than 1 MB.';
  for(const key of seen)for(let cut=key.indexOf('/');cut>0;cut=key.indexOf('/',cut+1))if(seen.has(key.slice(0,cut)))return `"${key.slice(0,cut)}" is both a file and a folder.`;
  if(!files.some(file=>file.path==='SKILL.md'))return 'A skill needs a SKILL.md file at its root.';
  return null;
}

export class Skills{
  constructor({directory,enabled=true,environment=null,logger=console}={}){
    requireValue(typeof directory==='string'&&directory,'Skills need a directory.');
    Object.assign(this,{directory:path.resolve(directory),enabled:enabled!==false,environment:environment || null,logger,skipped:new Map()});
  }
  // The real path of the skills folder, or null while it does not exist. Unfinished writes are cleared first.
  root(){
    let root;try{root=fs.realpathSync(this.directory);}catch(error){if(error.code==='ENOENT')return null;throw error;}
    if(!this.recovered){
      this.recovered=true;
      for(const name of fs.readdirSync(root)){
        const pending=/^\.(tmp|old)-([a-z0-9][a-z0-9-]{0,63})-[0-9a-f]{16}$/.exec(name);if(!pending)continue;
        // A replaced folder with no successor is the last good copy: put it back.
        if(pending[1]==='old'&&!fs.existsSync(path.join(root,pending[2])))fs.renameSync(path.join(root,name),path.join(root,pending[2]));
        else fs.rmSync(path.join(root,name),{recursive:true,force:true});
      }
    }
    return root;
  }
  // Reads one skill folder. Throws a plain Error with the reason when a file rule is broken.
  read(root,slug){
    const folder=path.join(root,slug),fail=reason=>{throw new Error(reason);};
    if(!fs.lstatSync(folder).isDirectory()||fs.realpathSync(folder)!==folder)fail('it is not a plain folder inside the skills folder');
    const files=[];let newest=0,total=0;
    const walk=(directory,prefix,depth)=>{
      for(const entry of fs.readdirSync(directory,{withFileTypes:true})){
        const relative=prefix+entry.name,full=path.join(directory,entry.name);
        // A hidden file or folder (.DS_Store, .git) is never read, served or counted.
        if(entry.name.startsWith('.'))continue;
        if(entry.isSymbolicLink())fail(`"${relative}" is a symlink`);
        if(entry.isDirectory()){
          if(depth>=skillLimits.depth)fail(`"${relative}" is deeper than ${skillLimits.depth} levels`);
          walk(full,relative+'/',depth+1);continue;
        }
        if(!entry.isFile())fail(`"${relative}" is not a regular file`);
        const problem=pathProblem(relative);if(problem)fail(problem);
        if(files.length>=skillLimits.files)fail(`it has more than ${skillLimits.files} files`);
        if(!fs.realpathSync(full).startsWith(folder+path.sep))fail(`"${relative}" is outside the skill folder`);
        const handle=fs.openSync(full,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW || 0));
        let raw,stat;
        try{
          stat=fs.fstatSync(handle);
          if(!stat.isFile())fail(`"${relative}" is not a regular file`);
          if(stat.size>skillLimits.fileBytes)fail(`"${relative}" is larger than 256 KB`);
          raw=fs.readFileSync(handle);
        }finally{fs.closeSync(handle);}
        if(raw.length>skillLimits.fileBytes)fail(`"${relative}" is larger than 256 KB`);
        total+=raw.length;if(total>skillLimits.totalBytes)fail('it is larger than 1 MB');
        let content;try{content=utf8.decode(raw);}catch{fail(`"${relative}" is not UTF-8 text`);}
        if(content.includes('\0'))fail(`"${relative}" is not UTF-8 text`);
        files.push({path:relative,content});newest=Math.max(newest,stat.mtimeMs);
      }
    };
    walk(folder,'',1);
    if(!files.some(file=>file.path==='SKILL.md'))fail('it has no SKILL.md at its root');
    return this.describe(slug,files.sort(bytewise),newest,total);
  }
  describe(slug,files,newest,size){
    const front=parseFrontmatter(files.find(file=>file.path==='SKILL.md').content);
    const metadata=front.metadata&&typeof front.metadata==='object'&&!Array.isArray(front.metadata)?front.metadata:{};
    const line=(value,fallback)=>typeof value==='string'&&value.trim()?value.trim():typeof value==='number'?String(value):fallback;
    const category=String(metadata['cstate-category'] ?? '').trim().toLowerCase(),systems=metadata['cstate-systems'];
    return {id:0,slug,name:line(front.name,slug),description:line(front.description,''),category:categories.includes(category)?category:'general',version:1,
      checksum:skillChecksum(files),size,files_count:files.length,min_role:'viewer',workspace_id:null,environment:this.environment,
      systems:(Array.isArray(systems)?systems:String(systems ?? '').split(',')).map(value=>String(value).trim()).filter(Boolean),
      source:'server',author:null,updated_at:new Date(newest).toISOString(),files};
  }
  // A skill that breaks a file rule is left out. The reason is logged once, and again when it changes.
  load(root,slug){
    try{const skill=this.read(root,slug);this.skipped.delete(slug);return skill;}
    catch(error){
      if(error.code==='ENOENT'||error.code==='ENOTDIR'){this.skipped.delete(slug);return null;}
      const reason=error.code?`it cannot be read (${error.code})`:error.message;
      if(this.skipped.get(slug)!==reason){this.skipped.set(slug,reason);this.logger.error(`Skill "${slug}" is skipped: ${reason}.`);}
      return null;
    }
  }
  slugs(root){return fs.readdirSync(root).filter(validSlug).sort();}
  list(){
    const root=this.enabled?this.root():null;if(!root)return [];
    const slugs=this.slugs(root);
    if(slugs.length>skillLimits.skills&&!this.skipped.has('*')){this.skipped.set('*','limit');this.logger.error(`The skills folder holds more than ${skillLimits.skills} skills. Only the first ${skillLimits.skills} are served.`);}
    return slugs.slice(0,skillLimits.skills).map(slug=>this.load(root,slug)).filter(Boolean).map(({files,...summary})=>summary);
  }
  get(slug){
    requireValue(this.enabled,'Skills are not enabled.',404);
    const root=this.root(),skill=root&&validSlug(slug)?this.load(root,slug):null;
    requireValue(skill,'Skill not found.',404);return skill;
  }
  // Writes the whole folder to a temporary sibling, then swaps it in with a rename.
  put(slug,input){
    requireValue(this.enabled,'Skills are not enabled.',404);
    requireValue(validSlug(slug),'Skill slug is 1 to 64 characters: a-z, 0-9 and "-", starting with a letter or digit.',422);
    const problem=filesProblem(input?.files);requireValue(!problem,problem,422);
    fs.mkdirSync(this.directory,{recursive:true,mode:0o700});
    const root=this.root(),target=path.join(root,slug),mark=randomBytes(8).toString('hex');
    const exists=fs.existsSync(target);
    requireValue(!exists||fs.lstatSync(target).isDirectory(),'A file with this name is in the skills folder.',409);
    requireValue(exists||this.slugs(root).length<skillLimits.skills,`The server holds at most ${skillLimits.skills} skills.`,409);
    const temp=path.join(root,`.tmp-${slug}-${mark}`),old=path.join(root,`.old-${slug}-${mark}`);
    try{
      fs.mkdirSync(temp,{mode:0o700});
      for(const file of input.files){
        const full=path.join(temp,...file.path.split('/'));
        fs.mkdirSync(path.dirname(full),{recursive:true,mode:0o700});
        fs.writeFileSync(full,file.content,{mode:0o600,flag:'wx'});
      }
      if(exists)fs.renameSync(target,old);
      try{fs.renameSync(temp,target);}catch(error){if(exists)fs.renameSync(old,target);throw error;}
    }catch(error){
      fs.rmSync(temp,{recursive:true,force:true});
      this.logger.error(`Skill "${slug}" was not written (${error.code || error.message}).`);throw error;
    }
    if(exists)fs.rmSync(old,{recursive:true,force:true});
    const {files,...summary}=this.get(slug);return summary;
  }
  remove(slug){
    requireValue(this.enabled,'Skills are not enabled.',404);
    const root=this.root(),target=root&&validSlug(slug)?path.join(root,slug):null;
    let stat;try{stat=target&&fs.lstatSync(target);}catch(error){if(error.code!=='ENOENT')throw error;}
    requireValue(stat?.isDirectory(),'Skill not found.',404);
    const old=path.join(root,`.old-${slug}-${randomBytes(8).toString('hex')}`);
    fs.renameSync(target,old);fs.rmSync(old,{recursive:true,force:true});this.skipped.delete(slug);
  }
}
