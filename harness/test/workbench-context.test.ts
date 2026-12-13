import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { buildModel } from "@oh-my-pi/pi-catalog/build";
import { buildSkillPromptMessage } from "@oh-my-pi/pi-coding-agent/extensibility/skills";
import { getMemoryRoot } from "@oh-my-pi/pi-coding-agent/memories";
import { buildCompactionV2Request, requestCompactionV2Streaming } from "@oh-my-pi/pi-agent-core/compaction/compaction-v2-streaming";
import { createWorkspaceTools, type WorkspaceTools } from "../src/workspace-tools";
import { WorkbenchContext, type WorkbenchContextOptions, type UploadReview } from "../src/workbench-context";
import { directory, STATE } from "../src/paths";
const adapters:WorkspaceTools[]=[],contexts:WorkbenchContext[]=[],roots:string[]=[];
const linuxTest=process.platform==="linux"?test:test.skip;
const png="iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jPz8AAAAASUVORK5CYII=";
const model=buildModel({provider:"attachment-compaction-fixture",id:"owned-vision",name:"Owned vision protocol fixture",api:"openai-responses",baseUrl:"https://fixture.invalid/v1",input:["text","image"],reasoning:false,cost:{input:0,output:0,cacheRead:0,cacheWrite:0},contextWindow:32000,maxTokens:1024,remoteCompaction:{enabled:true,v2StreamingEnabled:true}});
afterEach(async()=>{
  const failures:unknown[]=[];
  for(const context of contexts.splice(0)){try{await context.close();}catch(error){failures.push(error);}}
  for(const adapter of adapters.splice(0)){try{await adapter.close();}catch(error){failures.push(error);}}
  for(const root of roots.splice(0)) rmSync(root,{recursive:true,force:true});
  if(failures.length) throw new AggregateError(failures,"Context fixture cleanup failed");
});
async function fixture(overrides:Partial<WorkbenchContextOptions>={}){
  const workspace=mkdtempSync(join(realpathSync(process.platform==="linux"?"/var/tmp":tmpdir()),"context-source-"));roots.push(workspace);
  const profile=mkdtempSync(join(directory(join(STATE,"tests")),"context-profile-"));roots.push(profile);
  const reader=await createWorkspaceTools({workspace,workspaceAccess:"read-only"});adapters.push(reader);
  const base:WorkbenchContextOptions={mode:"workbench",profileDir:profile,workspaces:[{id:"main",logicalRoot:workspace,identity:`owned-linux:${workspace}`,remote:true,access:reader}],skillRoots:[],selection:"all",grants:{memory:true,learn:true,manageSkills:true,harvestWorkbenchRollouts:false},approveUpload:async()=>false,knownSecrets:()=>[]};
  const context=new WorkbenchContext({...base,...overrides});contexts.push(context);
  return {workspace,profile,reader,context,base};
}
linuxTest("native admitted skills use immutable snapshots and selected resource authority",async()=>{
  const f=await fixture();
  const skillRoot=join(f.profile,"approved-skills","team"),skillDir=join(skillRoot,"owned-review");mkdirSync(skillDir,{recursive:true});
  writeFileSync(join(skillDir,"SKILL.md"),"---\nname: owned-review\ndescription: Review an owned observation\n---\nADMITTED_SKILL_BODY\n");
  writeFileSync(join(skillDir,"notes.txt"),"OWNED_RESOURCE_BODY\n");
  const context=new WorkbenchContext({...f.base,skillRoots:[{id:"team",path:skillRoot}]});contexts.push(context);
  const loaded=await context.skillLoader(),skill=loaded.skills.find(value=>value.name==="owned-review");
  if(!skill) throw new Error("Native loader omitted the approved skill");
  writeFileSync(join(skillDir,"SKILL.md"),"CHANGED_AFTER_ADMISSION\n");
  const invocation=await buildSkillPromptMessage(skill,{args:"Use the owned observation"});
  expect(invocation.message).toContain("ADMITTED_SKILL_BODY");expect(invocation.message).not.toContain("CHANGED_AFTER_ADMISSION");
  expect((await context.readNativeSource("skill://owned-review/notes.txt")).content).toEqual([{type:"text",text:"OWNED_RESOURCE_BODY\n"}]);
  context.selectSkills([]);await context.skillLoader();
  await expect(context.readNativeSource("skill://owned-review/notes.txt")).rejects.toThrow("selection");
});
linuxTest("source-bound skill choices survive reopen without crossing workspace identities",async()=>{
  const f=await fixture();
  const skillRoot=join(f.profile,"approved-skills","team");
  for(const name of ["owned-a","owned-b"]){
    const path=join(skillRoot,name);mkdirSync(path,{recursive:true});
    writeFileSync(join(path,"SKILL.md"),`---\nname: ${name}\ndescription: An explicitly admitted review\n---\nBODY_${name}\n`);
  }
  const options={...f.base,skillRoots:[{id:"team",path:skillRoot}]};
  const first=new WorkbenchContext(options);contexts.push(first);
  await first.skillLoader();
  first.selectSkills(["owned-b"],first.skillSelection().revision);
  await first.close();
  const reopened=new WorkbenchContext(options);contexts.push(reopened);
  const native=await reopened.nativeContext();
  expect(native.skills?.map(skill=>skill.name)).toEqual(["owned-b"]);
  const skill=native.skills?.[0];if(!skill) throw new Error("Selected native skill is absent");
  expect((await buildSkillPromptMessage(skill,{args:"Inspect the owned source"})).message).toContain("BODY_owned-b");
  await expect(reopened.readNativeSource("skill://owned-a")).rejects.toThrow();
  expect((await reopened.readNativeSource("skill://owned-b")).content).toEqual([{type:"text",text:expect.stringContaining("BODY_owned-b")}]);
  const other=new WorkbenchContext({...options,workspaces:[{...options.workspaces[0]!,identity:"different-admitted-workspace-identity"}]});contexts.push(other);
  expect((await other.skillLoader()).skills.map(skill=>skill.name)).toEqual(["owned-a","owned-b"]);
});
linuxTest("changed or observed-missing skill sources cannot silently regain a persisted selection",async()=>{
  const f=await fixture();
  const skillRoot=join(f.profile,"approved-skills","team"),skillDir=join(skillRoot,"owned-review");mkdirSync(skillDir,{recursive:true});
  const original="---\nname: owned-review\ndescription: An admitted review\n---\nORIGINAL_REVIEW\n";
  writeFileSync(join(skillDir,"SKILL.md"),original);
  const options={...f.base,skillRoots:[{id:"team",path:skillRoot}]};
  const first=new WorkbenchContext(options);contexts.push(first);await first.skillLoader();
  const oldRevision=first.skillSelection().revision;
  first.selectSkills(["owned-review"],oldRevision);await first.close();
  writeFileSync(join(skillDir,"SKILL.md"),original.replace("ORIGINAL_REVIEW","CHANGED_REVIEW"));
  const changed=new WorkbenchContext(options);contexts.push(changed);
  expect((await changed.skillLoader()).skills.map(skill=>skill.name)).toEqual([]);
  expect(changed.skillSelection().skills.map(skill=>({name:skill.name,selected:skill.selected}))).toEqual([{name:"owned-review",selected:false}]);
  expect(()=>changed.selectSkills(["owned-review"],oldRevision)).toThrow();
  await expect(changed.readNativeSource("skill://owned-review")).rejects.toThrow();
  await changed.close();
  writeFileSync(join(skillDir,"SKILL.md"),original);
  const restored=new WorkbenchContext(options);contexts.push(restored);
  expect((await restored.skillLoader()).skills.map(skill=>skill.name)).toEqual([]);
  restored.selectSkills("all",restored.skillSelection().revision);
  expect((await restored.skillLoader()).skills.map(skill=>skill.name)).toEqual(["owned-review"]);
  rmSync(skillDir,{recursive:true});
  expect((await restored.skillLoader()).skills.map(skill=>skill.name)).toEqual([]);
  mkdirSync(skillDir);writeFileSync(join(skillDir,"SKILL.md"),original);
  expect((await restored.skillLoader()).skills.map(skill=>skill.name)).toEqual([]);
  restored.selectSkills("all",restored.skillSelection().revision);
  expect((await restored.skillLoader()).skills.map(skill=>skill.name)).toEqual(["owned-review"]);
});
linuxTest("project rules and file attachments use real readonly source bytes and mask known secrets",async()=>{
  const secret="owned-known-secret-value",reviews:UploadReview[]=[];
  const f=await fixture({knownSecrets:()=>[secret],approveUpload:async review=>{reviews.push(review);return true;}});
  writeFileSync(join(f.workspace,"AGENTS.md"),`Project rule ${secret}\n`);
  mkdirSync(join(f.workspace,".clinerules"));writeFileSync(join(f.workspace,".clinerules","owned.md"),"---\nalwaysApply: true\n---\nOWNED_CLINE_RULE\n");
  writeFileSync(join(f.workspace,"selected.txt"),`Selected source ${secret}\n`);
  const project=await f.context.projectContext();
  expect(project.contextFiles.map(file=>file.content).join("\n")).not.toContain(secret);
  expect(project.rules.some(rule=>rule.content.includes("OWNED_CLINE_RULE"))).toBe(true);
  const files=await f.context.attachments.readFiles({paths:["workspace://main/selected.txt"],cwd:f.workspace,model,source:"mention"});
  expect(files[0]?.content).toContain("Selected source");expect(files[0]?.content).not.toContain(secret);
  expect(reviews[0]?.text).not.toContain(secret);expect(reviews[0]?.redacted).toBe(true);
  const hostOnly=join(f.profile,"not-a-vm-attachment.txt");writeFileSync(hostOnly,"DO_NOT_READ_HOST");
  await expect(f.context.attachments.readFiles({paths:[hostOnly],cwd:f.workspace,model,source:"mention"})).rejects.toThrow("terminal-local");
});
linuxTest("actual model capability denial and cancelled approvals cannot create upload authority",async()=>{
  let reviews=0;const abort=new AbortController();
  const f=await fixture({approveUpload:async()=>{reviews++;abort.abort();return true;}});
  const image={type:"image" as const,mimeType:"image/png",data:png};
  const textOnly=buildModel({provider:"attachment-compaction-fixture",id:"owned-text",name:"Text fixture",api:"openai-responses",baseUrl:"https://fixture.invalid/v1",input:["text"],reasoning:false,cost:{input:0,output:0,cacheRead:0,cacheWrite:0},contextWindow:32000,maxTokens:1024});
  await expect(f.context.attachments.images({images:[image],cwd:f.workspace,model:textOnly,source:"paste"})).rejects.toThrow("does not accept images");expect(reviews).toBe(0);
  await expect(f.context.attachments.images({images:[image],cwd:f.workspace,model,source:"paste",signal:abort.signal})).rejects.toThrow();
  expect(reviews).toBe(1);
  await f.context.attachments.images({images:[image],cwd:f.workspace,model,source:"paste"});
  expect(reviews).toBe(2);
});
linuxTest("memory clear removes native memory and managed skills and retires old attachment authority",async()=>{
  const f=await fixture(),managed=join(f.context.agentDir,"managed-skills","old-memory");mkdirSync(managed,{recursive:true});
  writeFileSync(join(managed,"SKILL.md"),"---\nname: old-memory\ndescription: A workbench lesson\n---\nOLD_MANAGED_SKILL\n");
  const memory=getMemoryRoot(f.context.agentDir,f.workspace);mkdirSync(memory,{recursive:true});writeFileSync(join(memory,"learned.md"),"OLD_NATIVE_MEMORY\n");
  expect((await f.context.skillLoader()).skills.some(skill=>skill.name==="old-memory")).toBe(true);
  const next=await f.context.clearMemory(async()=>{await f.reader.close();});
  expect(existsSync(memory)).toBe(false);expect(existsSync(join(f.context.agentDir,"managed-skills"))).toBe(false);
  await expect(f.context.skillLoader()).rejects.toThrow("retired");
  await expect(f.context.attachments.beforeNativeSend({model,body:{input:[]}})).rejects.toThrow("retired");
  const reader=await createWorkspaceTools({workspace:f.workspace,workspaceAccess:"read-only"});adapters.push(reader);
  const clean=new WorkbenchContext({...f.base,workspaces:[{...f.base.workspaces[0]!,access:reader}]});contexts.push(clean);
  expect(clean.agentDir).toBe(next.agentDir);expect((await clean.skillLoader()).skills.some(skill=>skill.name==="old-memory")).toBe(false);
});
linuxTest("direct native V2 compaction reviews restored images before dispatch and reuses only exact approved bytes",async()=>{
  let approved=false,reviews=0,physical=0;
  const f=await fixture({approveUpload:async review=>{reviews++;expect(review.image?.data).toBe(png);return approved;}});
  const request=buildCompactionV2Request(model,[{role:"user",content:[{type:"input_text",text:"Restored history"},{type:"input_image",image_url:`data:image/png;base64,${png}`}]}],"Compact restored history.");
  const fetchFixture:typeof fetch=async()=>{
    physical++;
    return new Response(`data: ${JSON.stringify({type:"response.output_item.done",item:{type:"compaction",encrypted_content:"owned-protocol-fixture"}})}\n\ndata: ${JSON.stringify({type:"response.completed",response:{usage:{input_tokens:41,output_tokens:7,total_tokens:48}}})}\n\n`,{headers:{"content-type":"text/event-stream"}});
  };
  const options={fetch:fetchFixture,beforeSend:(candidate:Parameters<typeof f.context.attachments.beforeNativeSend>[0])=>f.context.attachments.beforeNativeSend(candidate)};
  await expect(requestCompactionV2Streaming(model,"owned-protocol-fixture-key",request,undefined,options)).rejects.toThrow("not approved");expect(physical).toBe(0);
  approved=true;const compacted=await requestCompactionV2Streaming(model,"owned-protocol-fixture-key",request,undefined,options);
  expect(compacted.retainedImageCount).toBe(1);expect(physical).toBe(1);
  await requestCompactionV2Streaming(model,"owned-protocol-fixture-key",request,undefined,options);
  expect(reviews).toBe(2);expect(physical).toBe(2);
});
