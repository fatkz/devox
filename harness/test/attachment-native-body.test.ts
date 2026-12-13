import { expect, test } from "bun:test";
import { nativeAttachmentImages } from "../src/attachment-native-body";
const png="iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jPz8AAAAASUVORK5CYII=";
test("restored aliased image content is legal but recursive native payloads are rejected",()=>{
  const shared={type:"input_image",image_url:`data:image/png;base64,${png}`};
  const found=nativeAttachmentImages({input:[{role:"user",content:[shared]},{role:"user",content:[shared]}]});
  expect(found).toEqual([{type:"image",mimeType:"image/png",data:png},{type:"image",mimeType:"image/png",data:png}]);
  const content:unknown[]=[]; content.push(content);
  expect(()=>nativeAttachmentImages({input:content})).toThrow("Cyclic");
});
test("remote image references opaque files and raw video cannot masquerade as reviewed inline data",()=>{
  for(const image of [{type:"input_image",image_url:"https://unadmitted.invalid/image.png"},{type:"input_image",file_id:"opaque"},{type:"image",source:{type:"url",url:"https://unadmitted.invalid"}},{type:"input_video",video_url:"data:video/mp4;base64,YQ=="},{fileData:{mimeType:"image/png",fileUri:"gs://unadmitted/image.png"}}]) {
    expect(()=>nativeAttachmentImages({input:[{role:"user",content:[image]}]})).toThrow();
  }
});
test("image examples in text and tool schemas do not become upload declarations",()=>{
  expect(nativeAttachmentImages({input:[{role:"user",content:[{type:"input_text",text:JSON.stringify({type:"input_image",image_url:"https://example.invalid"})}]}],tools:[{parameters:{example:{type:"image_url",image_url:"https://example.invalid"}}}]})).toEqual([]);
});
