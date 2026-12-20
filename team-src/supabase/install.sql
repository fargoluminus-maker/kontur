begin;
create schema if not exists kontur_private;
revoke all on schema kontur_private from public, anon, authenticated;
create table kontur_private.people (
 email text primary key check(email=lower(trim(email)) and length(email) between 3 and 254),
 user_id uuid unique, role text not null default 'member' check(role in ('member','admin')),
 tags text[] not null default '{}', active boolean not null default true,
 mail_enabled boolean not null default true);
create table kontur_private.tags (name text primary key check(length(name) between 1 and 48));
create table kontur_private.task (
 id uuid primary key default gen_random_uuid(), title text not null check(length(title) between 1 and 140),
 body text not null default '' check(length(body)<=12000), tags text[] not null default '{}',
 owner_id uuid references kontur_private.people(user_id), deadline date,
 status text not null default 'open' check(status in ('open','doing','done')),
 hidden boolean not null default false, deleted_at timestamptz,
 parent_id uuid references kontur_private.task(id),
 rev integer not null default 0,
 updated_at timestamptz not null default now());
create table kontur_private.dep (
 task_id uuid references kontur_private.task(id) on delete cascade,
 depends_on uuid references kontur_private.task(id) on delete cascade,
 primary key(task_id,depends_on), check(task_id<>depends_on));
create table kontur_private.outbox (
 id bigint generated always as identity primary key, recipient uuid not null,
 changed uuid not null, watched uuid not null,
 ready_at timestamptz not null default now(), delivered_at timestamptz,
 lease_until timestamptz, batch uuid, attempts int not null default 0);
create index kontur_outbox_wait on kontur_private.outbox (ready_at) where delivered_at is null;
alter table kontur_private.people enable row level security;
alter table kontur_private.tags enable row level security;
alter table kontur_private.task enable row level security;
alter table kontur_private.dep enable row level security;
alter table kontur_private.outbox enable row level security;
revoke all on all tables in schema kontur_private from public, anon, authenticated;
create function kontur_private.actor()
returns kontur_private.people language plpgsql set search_path='' as $$
declare who uuid:=auth.uid(); verified text; p kontur_private.people;
begin
 select lower(trim(u.email)) into verified from auth.users u where u.id=who and u.email_confirmed_at is not null;
 if verified is null then raise exception 'CONFIRMED_ACCOUNT_REQUIRED'; end if;
 update kontur_private.people set user_id=who where email=verified and user_id is null and active;
 select * into p from kontur_private.people x where x.user_id=who and x.email=verified and x.active;
 if not found then raise exception 'INVITE_REQUIRED'; end if;
 return p;
end $$;
create function kontur_private.visible(p kontur_private.people,t kontur_private.task)
returns boolean language sql immutable set search_path='' as $$
 select coalesce(p.active and (p.role='admin' or (t.deleted_at is null and not t.hidden and (t.owner_id=p.user_id or t.tags && p.tags))),false)
$$;
create function kontur_private.clean_tags(raw text[])
returns text[] language plpgsql set search_path='' as $$
declare outv text[];
begin
 if coalesce(cardinality(raw),0)>25 or exists(select 1 from unnest(raw) as x(v) where x.v is null or length(trim(x.v)) not between 1 and 48 or not exists(select 1 from kontur_private.tags t where t.name=lower(trim(x.v)))) then
 raise exception 'INVALID_TAGS'; end if;
 select coalesce(array_agg(distinct lower(trim(x.v))), '{}') into outv from unnest(raw) as x(v);
 return outv;
end $$;
create function kontur_private.note_change(actor_id uuid, changed_id uuid)
returns void language sql set search_path='' as $$
 insert into kontur_private.outbox(recipient,changed,watched)
 select distinct p.user_id,c.id,w.id
 from kontur_private.task c
 join kontur_private.task w on w.id<>c.id and (c.parent_id=w.id or exists(select 1 from kontur_private.dep d where (d.task_id=c.id and d.depends_on=w.id) or (d.task_id=w.id and d.depends_on=c.id)))
 join kontur_private.people p on p.user_id=w.owner_id
 where c.id=changed_id and not c.hidden and c.deleted_at is null and not w.hidden and w.deleted_at is null
 and p.active and p.mail_enabled and p.user_id<>actor_id
 and kontur_private.visible(p,w) and kontur_private.visible(p,c)
$$;
create function public.kontur_board()
returns jsonb language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor(); rows jsonb; users_out jsonb:='[]'; tag_out jsonb;
begin
 select coalesce(jsonb_agg(jsonb_build_object(
   'id',t.id,'title',t.title,'body',t.body,'tags',t.tags,'mine',coalesce(t.owner_id=p.user_id,false),'taken',t.owner_id is not null,
   'owner',case when p.role='admin' then (select x.email from kontur_private.people x where x.user_id=t.owner_id) else null end,
   'deadline',t.deadline,'status',t.status,'hidden',t.hidden,'deleted',t.deleted_at is not null,'rev',t.rev,
   'parent',case when exists(select 1 from kontur_private.task pt where pt.id=t.parent_id and kontur_private.visible(p,pt)) then t.parent_id else null end,
   'depends',coalesce((select jsonb_agg(d.depends_on) from kontur_private.dep d join kontur_private.task dt on dt.id=d.depends_on where d.task_id=t.id and kontur_private.visible(p,dt)),'[]'),
   'canClaim',t.owner_id is null and t.status='open' and not t.hidden and t.deleted_at is null and t.tags && p.tags
 ) order by t.updated_at desc),'[]') into rows
 from (select * from kontur_private.task x where kontur_private.visible(p,x) order by x.updated_at desc limit 500) t;
 select coalesce(jsonb_agg(name order by name),'[]') into tag_out from kontur_private.tags where p.role='admin' or name=any(p.tags);
 if p.role='admin' then
  select coalesce(jsonb_agg(jsonb_build_object('email',email,'role',role,'tags',tags,'active',active,'joined',user_id is not null) order by email),'[]') into users_out from kontur_private.people;
 end if;
 return jsonb_build_object('actor',jsonb_build_object('email',p.email,'role',p.role,'tags',p.tags,'mail',p.mail_enabled),'tasks',rows,'users',users_out,'tags',tag_out);
end $$;
create function public.kontur_claim(task_id uuid, expected integer, due date)
returns void language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin
 if due is null then raise exception 'DEADLINE_REQUIRED'; end if;
 update kontur_private.task t set owner_id=p.user_id, deadline=due, status='doing',rev=rev+1,updated_at=now()
 where t.id=task_id and t.rev=expected and t.owner_id is null and t.status='open' and t.deleted_at is null and not t.hidden and t.tags && p.tags;
 if not found then raise exception 'NOT_AVAILABLE_OR_CHANGED'; end if;
 perform kontur_private.note_change(p.user_id,task_id);
end $$;
create function public.kontur_work(task_id uuid, expected integer, due date, next_status text)
returns void language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin
 if due is null or next_status not in ('doing','done') or next_status is null then raise exception 'INVALID_UPDATE'; end if;
 update kontur_private.task t set deadline=due,status=next_status,rev=rev+1,updated_at=now()
 where t.id=task_id and t.rev=expected and t.owner_id=p.user_id and not t.hidden and t.deleted_at is null and (t.deadline is distinct from due or t.status<>next_status);
 if not found then raise exception 'NOT_CHANGED_OR_NOT_OWNER'; end if;
 perform kontur_private.note_change(p.user_id,task_id);
end $$;
create function public.kontur_release(task_id uuid, expected integer)
returns void language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin
 update kontur_private.task t set owner_id=null,deadline=null,status='open',rev=rev+1,updated_at=now()
 where t.id=task_id and t.rev=expected and t.owner_id=p.user_id and not t.hidden and t.deleted_at is null and t.status='doing';
 if not found then raise exception 'NOT_OWNER_OR_CHANGED'; end if;
 perform kontur_private.note_change(p.user_id,task_id);
end $$;
create function public.kontur_admin_task(task_id uuid, expected integer, title_in text, body_in text, tags_in text[], parent_in uuid, deps_in uuid[])
returns uuid language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor(); idv uuid; ts text[];
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 if coalesce(cardinality(deps_in),0)>30 then raise exception 'TOO_MANY_DEPENDENCIES'; end if;
 ts:=kontur_private.clean_tags(tags_in);
 -- Serialize graph edits so simultaneous changes cannot introduce cycles.
 perform pg_advisory_xact_lock(846501);
 if parent_in is not null and not exists(select 1 from kontur_private.task t where t.id=parent_in and t.deleted_at is null) then raise exception 'PARENT_UNAVAILABLE'; end if;
 if exists(select 1 from unnest(deps_in) d(v) where d.v is null or not exists(select 1 from kontur_private.task t where t.id=d.v and t.deleted_at is null)) then raise exception 'DEPENDENCY_UNAVAILABLE'; end if;
 if task_id is null then
  insert into kontur_private.task(title,body,tags,parent_id) values(trim(title_in),coalesce(body_in,''),ts,parent_in) returning id into idv;
 else
  idv:=task_id;
  if exists(with recursive walk(id) as (
    select parent_in where parent_in is not null union select t.parent_id from kontur_private.task t join walk w on t.id=w.id where t.parent_id is not null
  ) select 1 from walk where id=idv) then raise exception 'PARENT_CYCLE'; end if;
  if exists(with recursive walk(id) as (
    select unnest(deps_in) union select d.depends_on from kontur_private.dep d join walk w on d.task_id=w.id
  ) select 1 from walk where id=idv) then raise exception 'DEPENDENCY_CYCLE'; end if;
  update kontur_private.task t set title=trim(title_in),body=coalesce(body_in,''),tags=ts,parent_id=parent_in,updated_at=now(),rev=rev+1
   where t.id=idv and t.rev=expected and t.deleted_at is null;
  if not found then raise exception 'NOT_AVAILABLE_OR_CHANGED'; end if;
 end if;
 delete from kontur_private.dep d where d.task_id=idv;
 insert into kontur_private.dep(task_id,depends_on) select distinct idv,v from unnest(deps_in) d(v);
 perform kontur_private.note_change(p.user_id,idv);
 return idv;
end $$;
create function public.kontur_moderate(task_id uuid, expected integer, action_in text)
returns void language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 update kontur_private.task t set hidden=(action_in<>'show'),deleted_at=case action_in when 'delete' then now() else null end, rev=rev+1,updated_at=now()
 where t.id=task_id and t.rev=expected and ((t.deleted_at is null and action_in in ('hide','show','delete')) or (t.deleted_at is not null and action_in='restore'));
 if not found then raise exception 'NOT_AVAILABLE_OR_CHANGED'; end if;
end $$;
create function public.kontur_admin_tag(name_in text)
returns void language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 insert into kontur_private.tags(name) values(lower(trim(name_in))) on conflict do nothing;
end $$;
create function public.kontur_admin_person(email_in text, tags_in text[], active_in boolean)
returns void language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor(); keyv text:=lower(trim(email_in)); ts text[];
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 if keyv is null or keyv !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$' then raise exception 'INVALID_EMAIL'; end if;
 ts:=kontur_private.clean_tags(tags_in);
 -- Never grant roles from the browser; an admin cannot disable themselves.
 insert into kontur_private.people(email,tags,active) values(keyv,ts,active_in)
 on conflict(email) do update set tags=excluded.tags,active=case when kontur_private.people.role='admin' then true else excluded.active end;
end $$;
create function public.kontur_mail_pref(on_in boolean)
returns void language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin update kontur_private.people set mail_enabled=on_in where user_id=p.user_id; end $$;
revoke all on all functions in schema kontur_private from public, anon, authenticated;
do $$
declare f regprocedure;
begin
 for f in select p.oid::regprocedure from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname like 'kontur\_%'
 loop
 execute format('revoke all on function %s from public, anon, authenticated',f);
 execute format('grant execute on function %s to authenticated',f);
 end loop;
end $$;
commit;
begin;
create function public.kontur_mail_take()
returns jsonb language plpgsql security definer set search_path='' as $$
declare r uuid; b uuid; e text; notes integer;
begin
 perform pg_advisory_xact_lock(846502);
 if (select count(distinct x.batch) from kontur_private.outbox x where x.delivered_at>=date_trunc('day',now() at time zone 'UTC') at time zone 'UTC' or x.lease_until>now())>=80 then return null; end if;
 -- Exclude hidden/deleted and revoked-access changes even after queuing.
 update kontur_private.outbox q set delivered_at=now(),batch=null,lease_until=null
 where q.delivered_at is null and (q.lease_until is null or q.lease_until<=now()) and not exists(
  select 1 from kontur_private.people p join auth.users u on u.id=p.user_id and lower(trim(u.email))=p.email and u.email_confirmed_at is not null
  join kontur_private.task c on c.id=q.changed join kontur_private.task w on w.id=q.watched
  where p.user_id=q.recipient and p.mail_enabled and w.owner_id=p.user_id and w.deleted_at is null and not w.hidden and c.deleted_at is null and not c.hidden
   and kontur_private.visible(p,w) and kontur_private.visible(p,c)
   and (c.parent_id=w.id or exists(select 1 from kontur_private.dep d where (d.task_id=c.id and d.depends_on=w.id) or (d.task_id=w.id and d.depends_on=c.id)))
 );
 select q.recipient,q.batch into r,b from kontur_private.outbox q
 where q.delivered_at is null and q.attempts<8 and q.ready_at<=now()-interval '10 minutes' and (q.lease_until is null or q.lease_until<=now())
 and not exists(select 1 from kontur_private.outbox x where x.recipient=q.recipient and x.delivered_at is null and x.lease_until>now())
 order by (q.batch is null),q.id limit 1;
 if not found then return null; end if;
 if b is null then
  b:=gen_random_uuid();
  update kontur_private.outbox q set batch=b where q.recipient=r and q.batch is null and q.delivered_at is null and q.attempts<8;
 end if;
 update kontur_private.outbox q set lease_until=now()+interval '15 minutes',attempts=attempts+1 where q.batch=b and q.delivered_at is null;
 select p.email into e from kontur_private.people p where p.user_id=r;
 select count(distinct q.changed) into notes from kontur_private.outbox q where q.batch=b and q.delivered_at is null;
 return jsonb_build_object('batch',b,'to',e,'count',notes);
end $$;
create function public.kontur_mail_delivered(batch_in uuid)
returns void language sql security definer set search_path='' as $$
 update kontur_private.outbox set delivered_at=now(),lease_until=null where batch=batch_in and delivered_at is null
$$;
revoke all on function public.kontur_mail_take() from public,anon,authenticated;
revoke all on function public.kontur_mail_delivered(uuid) from public,anon,authenticated;
grant execute on function public.kontur_mail_take() to service_role;
grant execute on function public.kontur_mail_delivered(uuid) to service_role;
commit;
begin;
create function public.kontur_admin_backup()
returns jsonb language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 return jsonb_build_object('version',1,'created_at',now(),
  'tasks',(select coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) from kontur_private.task x),
  'dependencies',(select coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) from kontur_private.dep x),
  'tags',(select coalesce(jsonb_agg(x.name),'[]'::jsonb) from kontur_private.tags x),
  'members',(select coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) from kontur_private.people x));
end $$;
revoke all on function public.kontur_admin_backup() from public,anon,authenticated;
grant execute on function public.kontur_admin_backup() to authenticated;
commit;
