import {randomUUID} from 'node:crypto';
import {requireValue} from './errors.js';
import {allowed,serviceAccess} from './access.js';

const text=(value,max)=>typeof value==='string'&&value.length<=max;
const iso=value=>value?new Date(value).toISOString():null;
const publicAsk=a=>({id:a.id,title:a.title,detail:a.detail ?? null,agent:a.agent ?? null,device:a.device ?? null,kind:a.kind,state:a.state,
  createdAt:iso(a.createdAt),expiresAt:iso(a.expiresAt),answeredAt:iso(a.answeredAt),answeredBy:a.answeredBy ?? null,note:a.note ?? null});
// An agent asks; a responder answers. Asks live in the same private state file as pages and records.
export class Asks{
  constructor({store,now=Date.now,notify,limit=500}){
    Object.assign(this,{store,now,notify,limit});store.data.asks ||= [];store.data.audit ||= [];this.waiters=new Map();
  }
  get data(){return this.store.data.asks;}
  async change(action){
    return this.store.exclusive(()=>{
      const previous=structuredClone(this.data),audit=this.store.data.audit;
      try{const result=action();this.store.save();return result;}
      catch(error){this.store.data.asks=previous;this.store.data.audit=audit;throw error;}
    });
  }
  audit(principal,action,subject,extra={}){
    this.store.data.audit=[...this.store.data.audit,{at:new Date(this.now()).toISOString(),principal:principal?.id || 'local-service',action,subject,...extra}].slice(-2000);
  }
  // Cloud events are best-effort and never fail the ask change that caused them.
  emit(event,ask){try{this.notify?.(event,ask);}catch{}}
  // The service that created an ask can act on the answer. A failure there never fails the answer.
  changed(ask){try{if(ask)this.onChange?.(ask);}catch(error){console.error('Ask follow-up failed: '+error.message);}}
  wake(id){for(const done of this.waiters.get(id) || [])done();}
  // Responders and above see every ask. An agent sees only the asks it created.
  visible(principal){
    if(!principal||typeof principal!=='object'||allowed(principal,'respond'))return ()=>true;
    serviceAccess(principal,'agent');return ask=>ask.createdBy===principal.id;
  }
  find(id,principal){const ask=this.data.find(a=>a.id===id);requireValue(ask&&this.visible(principal)(ask),'Ask not found.',404);return ask;}
  async expire(){
    const due=()=>this.data.filter(a=>a.state==='pending'&&a.expiresAt<=this.now());
    if(!due().length)return;
    const ids=await this.change(()=>due().map(ask=>{ask.state='expired';return ask.id;}));
    for(const id of ids){this.wake(id);this.changed(this.data.find(a=>a.id===id));}
  }
  async tick(){return this.expire();}
  async create(input,principal){
    serviceAccess(principal,'agent');
    requireValue(text(input.title,200)&&input.title.trim(),'Ask needs a title (up to 200 characters).');
    requireValue(input.detail===undefined||input.detail===null||text(input.detail,4000),'Ask detail is too long (up to 4000 characters).');
    requireValue(input.agent===undefined||input.agent===null||text(input.agent,100),'Agent name is too long.');
    requireValue(input.device===undefined||input.device===null||text(input.device,255),'Device name is too long.');
    const kind=input.kind ?? 'approval';requireValue(['approval','question'].includes(kind),'Ask kind is approval or question.');
    const expiresIn=input.expiresIn ?? 3600;requireValue(Number.isInteger(expiresIn)&&expiresIn>=1&&expiresIn<=86400,'expiresIn is 1 to 86400 seconds.');
    await this.expire();
    const ask=await this.change(()=>{
      const now=this.now(),ask={id:randomUUID(),title:input.title.trim(),detail:input.detail || null,agent:input.agent || null,device:input.device || null,kind,state:'pending',
        createdAt:now,expiresAt:now+expiresIn*1000,answeredAt:null,answeredBy:null,note:null,createdBy:principal?.id || 'local-service'};
      this.data.push(ask);
      // Keep the newest asks. Closed asks leave first; a pending ask leaves only when nothing else can.
      while(this.data.length>this.limit){const closed=this.data.findIndex(a=>a.state!=='pending');this.data.splice(closed<0?0:closed,1);}
      this.audit(principal,'ask.created',ask.id);return ask;
    });
    this.emit('ask.created',ask);return publicAsk(ask);
  }
  async list({state='pending'}={},principal){
    requireValue(['pending','all'].includes(state),'state is pending or all.');
    const visible=this.visible(principal);await this.expire();
    return this.data.filter(a=>visible(a)&&(state==='all'||a.state==='pending')).map(publicAsk).reverse();
  }
  // With wait, the caller is held until the ask leaves pending, the wait ends or the caller disconnects.
  async get(id,principal,{wait=0,signal}={}){
    requireValue(Number.isFinite(wait)&&wait>=0&&wait<=55,'wait is 0 to 55 seconds.');
    this.find(id,principal);await this.expire();
    const ask=this.find(id,principal);
    if(wait>0&&ask.state==='pending'&&!signal?.aborted&&!this.stopping)await new Promise(resolve=>{
      const waiters=this.waiters.get(id) || new Set();this.waiters.set(id,waiters);
      const done=()=>{clearTimeout(timer);signal?.removeEventListener('abort',done);waiters.delete(done);if(!waiters.size)this.waiters.delete(id);resolve();};
      const timer=setTimeout(done,Math.max(0,Math.min(wait*1000,ask.expiresAt-this.now())));
      waiters.add(done);signal?.addEventListener('abort',done,{once:true});
    });
    await this.expire();return publicAsk(this.find(id,principal));
  }
  async answer(id,input,principal){
    serviceAccess(principal,'respond');
    requireValue(['approve','deny'].includes(input.decision),'decision is approve or deny.');
    requireValue(input.note===undefined||input.note===null||text(input.note,1000),'Note is too long (up to 1000 characters).');
    await this.expire();
    const ask=await this.change(()=>{
      const ask=this.find(id,principal);requireValue(ask.state==='pending',`Ask is already ${ask.state}.`,409);
      Object.assign(ask,{state:input.decision==='approve'?'approved':'denied',answeredAt:this.now(),answeredBy:principal?.name || principal?.id || 'local-service',note:input.note || null});
      this.audit(principal,'ask.answered',ask.id,{decision:input.decision});return ask;
    });
    this.wake(id);this.emit('ask.answered',ask);this.changed(ask);return publicAsk(ask);
  }
  // Shutdown releases every held request.
  stop(){this.stopping=true;for(const id of [...this.waiters.keys()])this.wake(id);}
}
