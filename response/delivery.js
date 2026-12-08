import nodemailer from 'nodemailer';

const xml=value=>String(value).replace(/[<>&"']/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&apos;'}[c]));
export function createDelivery({env=process.env,fetchImpl=fetch,mailTransport}={}){
  let smtp=mailTransport;
  return async function deliver(notification,member){
    const title=notification.title,body=notification.body || `${title}\n${notification.pageId?'Page: '+notification.pageId:'cState MonitorBot'}`;
    const post=async(url,options)=>{
      const target=new URL(url);
      if(target.protocol!=='https:'&&!(target.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(target.hostname)))throw new Error('Use HTTPS for notification delivery.');
      const response=await fetchImpl(target,{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),...options});
      if(!response.ok)throw new Error('Notification provider rejected delivery.');return response;
    };
    if(notification.channel==='email'){
      if(!smtp){if(!env.MONITORBOT_SMTP_URL)throw new Error('Configure MONITORBOT_SMTP_URL.');smtp=nodemailer.createTransport({url:env.MONITORBOT_SMTP_URL,connectionTimeout:15000,greetingTimeout:15000,socketTimeout:15000});}
      if(!env.MONITORBOT_EMAIL_FROM)throw new Error('Configure MONITORBOT_EMAIL_FROM.');
      return smtp.sendMail({from:env.MONITORBOT_EMAIL_FROM,to:member.email,subject:title,text:body});
    }
    if(notification.channel==='push'){
      const token=env[member.push.tokenEnv];
      return post(member.push.url,{headers:{Title:Buffer.from(title).toString('utf8').replace(/[^\x20-\x7E]/g,' '),Priority:notification.type==='page.triggered'?'urgent':'default',
        ...(token?{Authorization:`Bearer ${token}`}:{})},body});
    }
    if(notification.channel==='sms'){
      if(!env.TWILIO_ACCOUNT_SID||!env.TWILIO_AUTH_TOKEN||!env.TWILIO_FROM)throw new Error('Configure the SMS provider.');
      return post(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(env.TWILIO_ACCOUNT_SID)}/Messages.json`,{
        headers:{Authorization:'Basic '+Buffer.from(env.TWILIO_ACCOUNT_SID+':'+env.TWILIO_AUTH_TOKEN).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},
        body:new URLSearchParams({To:member.phone,From:env.TWILIO_FROM,Body:body})});
    }
    if(notification.channel==='phone'){
      if(!env.TWILIO_ACCOUNT_SID||!env.TWILIO_AUTH_TOKEN||!env.TWILIO_FROM)throw new Error('Configure the voice provider.');
      return post(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(env.TWILIO_ACCOUNT_SID)}/Calls.json`,{
        headers:{Authorization:'Basic '+Buffer.from(env.TWILIO_ACCOUNT_SID+':'+env.TWILIO_AUTH_TOKEN).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},
        body:new URLSearchParams({To:member.phone,From:env.TWILIO_FROM,Twiml:`<Response><Say>${xml(body)}</Say></Response>`})});
    }
    throw new Error('Unknown delivery channel.');
  };
}

export async function sendChat(target,event,fetchImpl=fetch){
  const text=event.title || `${event.type}: ${JSON.stringify(event.data)}`;
  const payload=target.kind==='discord'?{content:text,allowed_mentions:{parse:[]}}
    : target.kind==='teams'?{type:'message',attachments:[{contentType:'application/vnd.microsoft.card.adaptive',content:{$schema:'http://adaptivecards.io/schemas/adaptive-card.json',type:'AdaptiveCard',version:'1.4',body:[{type:'TextBlock',text,wrap:true}]}}]}
    : {text};
  if(!['slack','discord','teams','google-chat','webhook'].includes(target.kind))throw new Error('Unknown chat integration.');
  const response=await fetchImpl(target.url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(target.kind==='webhook'?event:payload),redirect:'error',signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw new Error('Chat delivery failed.');
}

export async function sendX(target,event,fetchImpl=fetch,env=process.env){
 const token=env[target.tokenEnv];if(!token)throw new Error('Configure an X OAuth user access token.');
 // X applies its current text/weighted-length rules. Provider rejection remains a
 // failed durable delivery; this module never silently claims a published post.
 const response=await fetchImpl('https://api.x.com/2/tweets',{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({text:event.title || event.data?.title || event.type})});
 if(!response.ok){await response.body?.cancel();throw new Error('X rejected the status post.');}const result=await response.json();if(!result.data?.id)throw new Error('X did not confirm a post id.');return {id:result.data.id};
}
