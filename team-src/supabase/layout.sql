begin;
create table kontur_private.section (
 id uuid primary key default gen_random_uuid(),
 title text not null check(length(title) between 1 and 100),
 parent_id uuid references kontur_private.section(id),
 created_at timestamptz not null default now()
);
alter table kontur_private.section enable row level security;
revoke all on kontur_private.section from public,anon,authenticated;
alter table kontur_private.task add column section_id uuid references kontur_private.section(id),
 add column pinned boolean not null default false,
 add column priority text not null default 'normal' check(priority in ('low','normal','high'));
create index kontur_section_tasks on kontur_private.task(section_id);
create function public.kontur_section(section_in uuid, title_in text, parent_in uuid, action_in text)
returns uuid language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor(); outid uuid;
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 perform pg_advisory_xact_lock(846503);
 if action_in='delete' then
  if exists(select 1 from kontur_private.task t where t.section_id=section_in) or exists(select 1 from kontur_private.section s where s.parent_id=section_in) then raise exception 'SECTION_NOT_EMPTY'; end if;
  delete from kontur_private.section s where s.id=section_in returning s.id into outid;
  if not found then raise exception 'SECTION_UNAVAILABLE'; end if;
  return outid;
 end if;
 if action_in<>'save' or action_in is null then raise exception 'INVALID_ACTION'; end if;
 if parent_in is not null and not exists(select 1 from kontur_private.section s where s.id=parent_in) then raise exception 'SECTION_UNAVAILABLE'; end if;
 if exists(with recursive parents(id) as (
   select parent_in where parent_in is not null union select s.parent_id from kontur_private.section s join parents p2 on p2.id=s.id where s.parent_id is not null
 ) select 1 from parents where id=section_in) then raise exception 'SECTION_CYCLE'; end if;
 if section_in is null then
  insert into kontur_private.section(title,parent_id) values(trim(title_in),parent_in) returning id into outid;
 else
  update kontur_private.section s set title=trim(title_in),parent_id=parent_in where s.id=section_in returning s.id into outid;
  if not found then raise exception 'SECTION_UNAVAILABLE'; end if;
 end if;
 return outid;
end $$;
create function public.kontur_admin_task_layout(task_id uuid, expected integer, title_in text, body_in text, tags_in text[], parent_in uuid, deps_in uuid[], section_in uuid, priority_in text, pinned_in boolean)
returns uuid language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor(); idv uuid;
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 if priority_in is null or priority_in not in ('low','normal','high') or pinned_in is null then raise exception 'INVALID_LAYOUT'; end if;
 if section_in is not null and not exists(select 1 from kontur_private.section s where s.id=section_in) then raise exception 'SECTION_UNAVAILABLE'; end if;
 idv:=public.kontur_admin_task(task_id,expected,title_in,body_in,tags_in,parent_in,deps_in);
 update kontur_private.task t set section_id=section_in, priority=priority_in,pinned=pinned_in where t.id=idv;
 return idv;
end $$;
create function public.kontur_board_layout()
returns jsonb language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor(); b jsonb; rows jsonb; folders jsonb;
begin
 b:=public.kontur_board();
 select coalesce(jsonb_agg(e.item||jsonb_build_object('section',t.section_id,'priority',t.priority,'pinned',t.pinned) order by e.pos),'[]') into rows
 from jsonb_array_elements(b->'tasks') with ordinality e(item,pos) join kontur_private.task t on t.id=(e.item->>'id')::uuid;
 with recursive visible_folders(id) as (
  select distinct (x.value->>'section')::uuid from jsonb_array_elements(rows) x where x.value->>'section' is not null
  union select s.parent_id from kontur_private.section s join visible_folders f on f.id=s.id where s.parent_id is not null
 )
 select coalesce(jsonb_agg(jsonb_build_object('id',s.id,'title',s.title,'parent',s.parent_id) order by s.title),'[]') into folders
 from kontur_private.section s where p.role='admin' or s.id in (select f.id from visible_folders f);
 return b||jsonb_build_object('tasks',rows,'sections',folders);
end $$;
create or replace function public.kontur_admin_backup()
returns jsonb language plpgsql security definer set search_path='' as $$
declare p kontur_private.people:=kontur_private.actor();
begin
 if p.role<>'admin' then raise exception 'ADMIN_ONLY'; end if;
 return jsonb_build_object('version',1,'created_at',now(),
  'tasks',(select coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) from kontur_private.task x),
  'sections',(select coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) from kontur_private.section x),
  'dependencies',(select coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) from kontur_private.dep x),
  'tags',(select coalesce(jsonb_agg(x.name),'[]'::jsonb) from kontur_private.tags x),
  'members',(select coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) from kontur_private.people x));
end $$;
revoke all on function public.kontur_board_layout(),public.kontur_section(uuid,text,uuid,text),public.kontur_admin_task_layout(uuid,integer,text,text,text[],uuid,uuid[],uuid,text,boolean) from public,anon,authenticated;
grant execute on function public.kontur_board_layout(),public.kontur_section(uuid,text,uuid,text),public.kontur_admin_task_layout(uuid,integer,text,text,text[],uuid,uuid[],uuid,text,boolean) to authenticated;
commit;
