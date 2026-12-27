// Контур — Фатуи. Server-authorized account administration.
// All privileged data and changes use owner-checked Supabase RPCs; no secret key in browser.
const BLOCKED_ERRORS = new Set(["KONTUR_ACCOUNT_BLOCKED","KONTUR_EMAIL_BLOCKED","KONTUR_ACCOUNT_REMOVED","CONFIRMED_ACCOUNT_REQUIRED","INVITE_REQUIRED"]);
const errorText = error => ({
  KONTUR_OWNER_REQUIRED: "Управление аккаунтами доступно только владельцу.",
  KONTUR_OWNER_PROTECTED: "Аккаунт и адрес владельца нельзя удалить или заблокировать.",
  KONTUR_ACCOUNT_BLOCKED: "Доступ этой учётной записи заблокирован.",
  KONTUR_EMAIL_BLOCKED: "Доступ этого email заблокирован.",
  KONTUR_ACCOUNT_REMOVED: "Эта учётная запись удалена.",
  KONTUR_ACCOUNT_NOT_FOUND: "Учётная запись не найдена. Обновите список.",
  KONTUR_INVITE_NOT_FOUND: "Приглашение не найдено. Обновите список.",
  KONTUR_INVALID_EMAIL: "Проверьте адрес email.",
  KONTUR_INVALID_ACTION: "Неизвестное действие.",
  KONTUR_ACCOUNT_HAS_REFERENCES: "Удаление остановлено: с аккаунтом связаны данные. Заблокируйте его вместо удаления.",
  KONTUR_INVITE_HAS_REFERENCES: "Приглашение связано с данными. Отключите доступ вместо удаления.",
})[error?.message] || (["PGRST202","42883"].includes(error?.code)
  ? "Управление аккаунтами ещё не подключено к этой базе. Обратитесь к владельцу."
  : "Сервер не выполнил запрос. Изменения не подтверждены. Попробуйте обновить список.");
export function isAccountOwner(actor) {
  return actor?.can_manage_accounts === true && actor?.role === "admin" && Boolean(normalize(actor?.email));
}
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}
function btn(text, handler, extra = "secondary") {
  const node = el("button",text,extra);
  node.type = "button";
  node.addEventListener("click",handler);
  return node;
}
const normalize = value => String(value||"").trim().toLowerCase();
function dateText(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.valueOf())) return "—";
  return new Intl.DateTimeFormat("ru-RU",{dateStyle:"short",timeStyle:"short"}).format(date);
}
function stateOf(row) {
  if (row.account_blocked || row.email_blocked || row.auth_banned) return "blocked";
  if (!row.user_id) return "pending";
  if (!row.confirmed_at) return "unconfirmed";
  if (!row.allowed_active) return "noaccess";
  return row.active_recently ? "recent" : "idle";
}
const stateLabels = {
  blocked:"Заблокирован",pending:"Не зарегистрирован",unconfirmed:"Email не подтверждён",
  noaccess:"Нет доступа",recent:"Активность недавно",idle:"Нет недавней активности"
};
const conditionLabels = {
  all:"Все записи",recent:"Активность недавно",idle:"Нет недавней активности",blocked:"Заблокированные",
  pending:"Не зарегистрированы",unconfirmed:"Не подтверждены",noaccess:"Без доступа"
};
export function createAccountAdmin({rpc,notify = () => {},afterChange,actor}) {
  const ownerEmail = normalize(actor?.email);
  const panel = el("section",null,"team-panel admin-panel");
  panel.setAttribute("aria-labelledby","account-admin-title");
  const title = el("h2","Управление аккаунтами"); title.id = "account-admin-title";
  panel.append(title,el("p","Регистрация, подтверждение email, доступ к доске и активность пользователей. Активность — отметка от открытой вкладки за последние 3 минуты, а не точный статус онлайн.","muted"));
  if (!isAccountOwner(actor)) {
    panel.append(el("p","Управление аккаунтами доступно только владельцу.","admin-status"));
    return panel;
  }
  const toolbar = el("div",null,"admin-toolbar");
  const searchLabel = el("label","Найти по email");
  const search = el("input",null,"field");
  search.type = "search"; search.placeholder = "name@example.com"; searchLabel.append(search);
  const filterLabel = el("label","Состояние");
  const filter = el("select",null,"field");
  for (const [value,label] of Object.entries(conditionLabels)) {
    const option=el("option",label);option.value=value;filter.append(option);
  }
  filterLabel.append(filter);filter.value="all";
  const refresh = btn("Обновить список",()=>load());
  toolbar.append(searchLabel,filterLabel,refresh);
  const summary = el("div",null,"admin-status admin-summary");
  const result = el("p","Загружаем список…","admin-status");
  result.setAttribute("role","status"); result.setAttribute("aria-live","polite");
  const wrap = el("div",null,"admin-table-wrap");
  const table = el("table",null,"admin-table");
  const caption = el("caption","Аккаунты и адреса"); table.append(caption);
  const head=el("thead"), header=el("tr");
  for (const label of ["Пользователь","Состояние","Регистрация / вход","Последняя активность","Действия"]) {
    const th=el("th",label);th.scope="col";header.append(th);
  }
  head.append(header);const body=el("tbody");table.append(head,body);wrap.append(table);
  const emailBlock = el("form",null,"admin-toolbar team-divider");
  emailBlock.append(el("h3","Заблокировать email"));
  const emailLabel=el("label","Адрес email"), emailInput=el("input",null,"field");
  emailInput.type="email";emailInput.required=true;emailInput.maxLength=320;
  emailInput.placeholder="name@example.com";emailLabel.append(emailInput);
  const emailSubmit=el("button","Заблокировать адрес","secondary team-orange"); emailSubmit.type="submit";
  emailBlock.append(emailLabel,emailSubmit);
  panel.append(toolbar,summary,result,wrap,emailBlock);
  let rows=[],ready=false,busy=false,serial=0;
  function setBusy(flag) {
    busy=flag; refresh.disabled=flag; emailSubmit.disabled=flag||!ready;
    body.querySelectorAll("button").forEach(button=>button.disabled=flag);
    panel.setAttribute("aria-busy",String(flag));
  }
  function render() {
    const registered=rows.filter(r=>r.user_id).length;
    const active=rows.filter(r=>stateOf(r)==="recent").length;
    const blocked=rows.filter(r=>stateOf(r)==="blocked").length;
    summary.textContent="Зарегистрировано: "+registered+"  ·  Активность за 3 мин: "+active+"  ·  Заблокировано: "+blocked;
    const term=normalize(search.value);
    const filtered=rows.filter(r=>(!term||normalize(r.email).includes(term))&&
      (filter.value==="all"||stateOf(r)===filter.value));
    body.replaceChildren();
    if (!filtered.length) {
      const empty=el("td",ready?"Нет записей по выбранным фильтрам.":"Список ещё не загружен.");empty.colSpan=5;
      const tr=el("tr");tr.append(empty);body.append(tr);return;
    }
    for (const row of filtered) {
      const status=stateOf(row),email=normalize(row.email);
      const protectedOwner=!!ownerEmail && email===ownerEmail;
      const tr=el("tr");
      const who=el("td");who.append(el("strong",row.email||"Без email"),el("div",row.role==="admin"?"Администратор":row.invited?"Участник":"Вне команды","muted"));
      const state=el("td");state.append(el("span",stateLabels[status],"admin-status admin-status-"+status));
      const badges=[];
      if(row.email_blocked)badges.push("Email заблокирован");
      if(row.account_blocked)badges.push("Аккаунт заблокирован");
      if(row.auth_banned && !row.account_blocked && !row.email_blocked)badges.push("Внешняя блокировка Auth");
      if(!row.allowed_active && row.invited)badges.push("Доступ выключен");
      if(row.identity_conflict)badges.push("Адрес привязан к прежней учётной записи; автоматического переноса нет");
      if(badges.length)state.append(el("div",badges.join(" · "),"muted"));
      const registeredAt=el("td");registeredAt.append(el("div","Создан: "+dateText(row.registered_at)),el("div","Вход: "+dateText(row.last_sign_in_at),"muted"));
      const activity=el("td",dateText(row.last_seen_at));
      const actions=el("td"), actionBox=el("div",null,"admin-actions");actions.append(actionBox);
      const target={user_id_in:row.user_id??null,email_in:email||null};
      if (protectedOwner) actionBox.append(el("span","Защищённый аккаунт","muted"));
      else {
        if (row.user_id) {
          actionBox.append(btn(row.account_blocked?"Разблокировать аккаунт":"Заблокировать аккаунт",
            ()=>action(row.account_blocked?"unblock_account":"block_account",target,
              row.account_blocked?null:"Заблокировать доступ учётной записи "+(email||row.user_id)+"?"),
            row.account_blocked?"secondary":"secondary team-orange"));
          actionBox.append(btn("Удалить аккаунт",()=> {
            const phrase = email||row.user_id;
            const answer=window.prompt("Безвозвратно удалить учётную запись "+phrase+"? Задачи сохраняются. Старое приглашение деактивируется; если этот пользователь зарегистрируется заново, права и задачи не перенесутся автоматически. Введите адрес email или идентификатор для подтверждения:", "");
            if (normalize(answer)===normalize(phrase))action("delete_account",target,null);
          },"secondary team-orange"));
        }
        if (email) actionBox.append(btn(row.email_blocked?"Разблокировать email":"Заблокировать email",
            ()=>action(row.email_blocked?"unblock_email":"block_email",target,
              row.email_blocked?null:"Заблокировать email "+email+" и регистрацию с этим адресом?"),
            row.email_blocked?"secondary":"secondary team-orange"));
        if (row.invited) actionBox.append(btn("Удалить приглашение",()=>action("delete_email",target,
            "Удалить приглашение "+email+"? Доступ к доске будет отозван; аккаунт и задачи сохранятся."),"secondary team-orange"));
      }
      tr.append(who,state,registeredAt,activity,actions);body.append(tr);
    }
    if(busy)body.querySelectorAll("button").forEach(button=>button.disabled=true);
  }
  search.addEventListener("input",render);filter.addEventListener("change",render);
  async function load() {
    const token=++serial;setBusy(true);result.textContent="Загружаем список…";
    try {
      const data=await rpc("kontur_admin_accounts_v1");
      if(token!==serial)return;
      if(!data||!Array.isArray(data.users))throw Error("Invalid response");
      rows=data.users;ready=true;render();result.textContent="Проверено: "+dateText(data.server_time||new Date().toISOString());
    }catch(error){if(token===serial){rows=[];ready=false;render();result.textContent=errorText(error);}}
    finally{if(token===serial)setBusy(false);}
  }
  async function action(name, target, confirmText) {
    if(!ready||busy)return;
    if(confirmText&&!window.confirm(confirmText))return;
    setBusy(true);
    try {
      await rpc("kontur_admin_account_action_v1",{action_in:name,...target});
      notify("Изменения подтверждены сервером.");
      // Never reset or overwrite a task, project, or cached user record locally.
      if(afterChange)await afterChange(); else await load();
    }catch(error){const message=errorText(error);result.textContent=message;notify(message);}
    finally{setBusy(false);}
  }
  emailBlock.addEventListener("submit",event=>{
    event.preventDefault();const email=normalize(emailInput.value);
    if(!emailBlock.reportValidity()||!email||busy)return;
    if(email===ownerEmail){notify("Адрес владельца защищён.");return;}
    action("block_email",{user_id_in:null,email_in:email},"Заблокировать email "+email+" и регистрацию с этим адресом?");
  });
  void load();return panel;
}
let heartbeatStarted=false,heartbeatBusy=false,heartbeatStopped=false,heartbeatTimer;
export function startAccountHeartbeat(rpc,onDenied=()=>{}) {
  if(heartbeatStarted&&!heartbeatStopped)return;
  if(heartbeatStopped)return;
  heartbeatStarted=true;
  async function tick() {
    if(heartbeatBusy||heartbeatStopped||document.visibilityState!=="visible")return;
    heartbeatBusy=true;
    try{await rpc("kontur_activity_ping_v1");}
    catch(error){
      if(BLOCKED_ERRORS.has(error?.message)){heartbeatStopped=true;clearInterval(heartbeatTimer);onDenied(error);}
      else if(["PGRST202","42883"].includes(error?.code)){heartbeatStopped=true;clearInterval(heartbeatTimer);}
    }
    finally{heartbeatBusy=false;}
  }
  heartbeatTimer=setInterval(tick,60_000);
  document.addEventListener("visibilitychange",tick);
  void tick();
}
