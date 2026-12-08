export function createTeamView({request,node,table,action,show,can}){
 const $=s=>document.querySelector(s);let users=[];
 async function load(){const [data,audit]=await Promise.all([request('team'),request('team/audit')]);users=data.users;
  table('#team-list',['Member','Username','Role','Access',''],users.map(u=>[u.name,u.username,u.role,u.disabled?'Disabled':'Active',action('Edit',()=>{const f=$('#team-form').elements;for(const key of ['username','name','role','memberId'])f[key].value=u[key] || '';f.disabled.checked=u.disabled;f.password.value='';$('#team-editor').open=true;f.username.focus();})]));
  table('#audit-list',['Time','Principal','Action','Result'],audit.audit.slice(-100).reverse().map(e=>[new Date(e.at).toLocaleString(),users.find(u=>u.id===e.principal)?.name || e.principal,e.action,e.status || 'Saved']));
 }
 $('#team-form').addEventListener('submit',async e=>{e.preventDefault();try{const f=e.target.elements;await request('team',{method:'POST',body:{username:f.username.value,name:f.name.value,role:f.role.value,memberId:f.memberId.value,disabled:f.disabled.checked,...(f.password.value?{password:f.password.value}:{})}});f.password.value='';await load();show('Member saved. Existing sessions revoked.');}catch(error){show(error.message,true);}});
 return {load};
}
