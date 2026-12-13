import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createWorkspaceTools, type WorkspaceTools } from "../src/workspace-tools";
import { validWorkspaceVideoResult } from "../src/workspace-video";
const adapters:WorkspaceTools[]=[],directories:string[]=[];
const linuxTest=process.platform==="linux"?test:test.skip;
afterEach(async()=>{
  const failures:unknown[]=[];
  for(const adapter of adapters.splice(0)) {try{await adapter.close();}catch(error){failures.push(error);}}
  for(const path of directories.splice(0)) rmSync(path,{recursive:true,force:true});
  if(failures.length) throw new AggregateError(failures,"Media fixture cleanup failed");
});
function directory():string { const value=mkdtempSync(join(realpathSync(process.platform==="linux"?"/var/tmp":tmpdir()),"contained-video-"));directories.push(value);return value; }
async function fixture(){
  const workspace=directory(),writer=await createWorkspaceTools({workspace,workspaceAccess:"read-write"});adapters.push(writer);
  const made=await writer.executeBash("/usr/bin/ffmpeg -hide_banner -loglevel error -nostdin -y -f lavfi -i testsrc2=size=96x64:rate=6 -t 2 -threads 1 -c:v ffv1 clip.mkv",{timeoutMs:15000});
  expect(made.exitCode).toBe(0);await writer.close();
  const reader=await createWorkspaceTools({workspace,workspaceAccess:"read-only"});adapters.push(reader);
  return {workspace,reader};
}
linuxTest("real contained media returns a six-frame contact sheet and consistent native frame/time selection",async()=>{
  const {workspace,reader}=await fixture(),original=readFileSync(join(workspace,"clip.mkv"));
  const request={operation:"video" as const,path:"clip.mkv",maxBytes:1024*1024};
  const contact=await reader.source(request);
  expect(validWorkspaceVideoResult(contact,request)).toBe(true);
  if(contact.kind!=="video") throw new Error("Missing actual contact sheet");
  expect(contact.bytes).toBe(original.length);expect(contact.frames).toBe(6);
  const sheet=await new Bun.Image(Buffer.from(contact.preview.data,"base64")).metadata();
  expect(sheet.width).toBe(960);expect(sheet.height).toBe(480);
  const first=await reader.source({...request,selector:"0"}),later=await reader.source({...request,selector:"6"}),timed=await reader.source({...request,selector:"1s"});
  if(first.kind!=="video"||later.kind!=="video"||timed.kind!=="video") throw new Error("Missing selected native frame");
  expect(first.preview.sha256).not.toBe(later.preview.sha256);
  expect(timed.preview.sha256).toBe(later.preview.sha256);
  expect(readFileSync(join(workspace,"clip.mkv"))).toEqual(original);
},90000);
linuxTest("media rejects escaping sources bounds and past-end selectors without retaining operation temp",async()=>{
  const {workspace,reader}=await fixture(),outside=directory();
  writeFileSync(join(outside,"outside.mkv"),readFileSync(join(workspace,"clip.mkv")));
  symlinkSync(join(outside,"outside.mkv"),join(workspace,"escape.mkv"));
  for(const path of ["escape.mkv","../outside.mkv",join(outside,"outside.mkv")]) await expect(reader.source({operation:"video",path,maxBytes:1024*1024})).rejects.toThrow();
  await expect(reader.source({operation:"video",path:"clip.mkv",maxBytes:16})).rejects.toThrow("byte bound");
  await expect(reader.source({operation:"video",path:"clip.mkv",maxBytes:1024*1024,selector:"20s"})).rejects.toThrow("past the end");
  const clean=await reader.executeBash("/usr/bin/python3 -c 'import os; assert not [n for n in os.listdir(os.environ[\"TMPDIR\"]) if n.startswith(\"workspace-media-\")]; print(\"clean\")'");
  expect(clean.exitCode).toBe(0);expect(clean.output.trim()).toBe("clean");
},90000);
linuxTest("writable source grants cannot acquire the private video preview capability",async()=>{
  const workspace=directory(),writer=await createWorkspaceTools({workspace,workspaceAccess:"read-write"});adapters.push(writer);
  await expect(writer.source({operation:"video",path:"clip.mkv",maxBytes:1024})).rejects.toThrow("ungranted");
});
