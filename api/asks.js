import {randomUUID} from 'node:crypto';
import {requireValue} from './errors.js';
import {allowed,capabilities,serviceAccess} from './access.js';

const text=(value,max)=>typeof value==='string'&&value.length<=max;
const iso=value=>value?new Date(value).toISOString():null;
// Who acts. A person who acts through an AI app (cState Cloud says so) is another actor than the same person in the app.
const actor=principal=>principal&&typeof principal==='object'?principal.id+(principal.via?'\n'+principal.via:''):'local-service';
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
  // Who has to approve a pending ask: null (anyone who may answer), 'respond' (a person with that permission) or 'admin'.
  // Only the service that made the ask sets this (see security/responses.js). It is worked out at each call, so a new setting counts at once.
  needed(ask){return ask.kind==='approval'&&ask.state==='pending'?this.requires?.(ask) ?? null:null;}
  mayApprove(ask,principal){
    if(!principal||typeof principal!=='object')return true;
    // Nobody approves what they asked for themselves. They can still deny it.
    if(this.own(ask,principal))return false;
    const need=this.needed(ask),held=capabilities(principal);
    return need==='admin'?held.includes('admin'):need==='respond'?held.includes('respond')||held.includes('admin'):allowed(principal,'respond');
  }
  own(ask,principal){return !!principal&&typeof principal==='object'&&actor(principal)===(ask.actor ?? ask.createdBy);}
  public(ask,principal){return {...publicAsk(ask),requires:this.needed(ask),canApprove:ask.state==='pending'&&this.mayApprove(ask,principal)};}
  // The service that made these asks does not need an answer any more.
  async withdraw(ids){
    const due=()=>this.data.filter(a=>ids.includes(a.id)&&a.state==='pending');if(!due().length)return;
    await this.change(()=>{for(const ask of due())ask.state='expired';});for(const id of ids)this.wake(id);
  }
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
        createdAt:now,expiresAt:now+expiresIn*1000,answeredAt:null,answeredBy:null,note:null,createdBy:principal?.id || 'local-service',actor:actor(principal)};
      this.data.push(ask);
      // Keep the newest asks. Closed asks leave first; a pending ask leaves only when nothing else can.
      while(this.data.length>this.limit){const closed=this.data.findIndex(a=>a.state!=='pending');this.data.splice(closed<0?0:closed,1);}
      this.audit(principal,'ask.created',ask.id);return ask;
    });
    this.emit('ask.created',ask);return this.public(ask,principal);
  }
  async list({state='pending'}={},principal){
    requireValue(['pending','all'].includes(state),'state is pending or all.');
    const visible=this.visible(principal);await this.expire();
    return this.data.filter(a=>visible(a)&&(state==='all'||a.state==='pending')).map(a=>this.public(a,principal)).reverse();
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
    await this.expire();return this.public(this.find(id,principal),principal);
  }
  async answer(id,input,principal){
    serviceAccess(principal,'respond');
    requireValue(['approve','deny'].includes(input.decision),'decision is approve or deny.');
    requireValue(input.note===undefined||input.note===null||text(input.note,1000),'Note is too long (up to 1000 characters).');
    await this.expire();
    const ask=await this.change(()=>{
      const ask=this.find(id,principal);requireValue(ask.state==='pending',`Ask is already ${ask.state}.`,409);
      // Anyone who may answer can say no.
      requireValue(input.decision==='deny'||this.mayApprove(ask,principal),this.own(ask,principal)?'You asked for this, so another person approves it. You can still deny it.':this.needed(ask)==='admin'?'An admin approves this. You can still deny it.':'This token cannot approve security steps. Sign in as a person who can respond.',403,'approval_not_allowed');
      Object.assign(ask,{state:input.decision==='approve'?'approved':'denied',answeredAt:this.now(),answeredBy:principal?.name || principal?.id || 'local-service',note:input.note || null});
      this.audit(principal,'ask.answered',ask.id,{decision:input.decision});return ask;
    });
    this.wake(id);this.emit('ask.answered',ask);this.changed(ask);return this.public(ask,principal);
  }
  // Shutdown releases every held request.
  stop(){this.stopping=true;for(const id of [...this.waiters.keys()])this.wake(id);}
}
