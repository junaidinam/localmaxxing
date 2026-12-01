import Foundation
import WebKit

/// The document-start closure owns counters. Guest code cannot publish counts,
/// replace the getter or access mutable state. Source equality is measured with
/// captured native Function.toString before app code executes.
enum LocalMaxxingRuntimeConsumerTrace {
    static func instrument(_ resource: LocalMaxxingRuntimeResource, plan: LocalMaxxingRuntimeUsePlan?) -> LocalMaxxingRuntimeResource {
        guard let plan, !plan.consumerTrace.isEmpty, resource.mimeType == "text/javascript" || resource.mimeType == "application/javascript",
              let source = String(data: resource.data, encoding: .utf8) else { return resource }
        var additions = ""
        for row in plan.consumerTrace {
            let sides = row["profile"] == "feature-components-v1" ? ["producer", "action", "consumer"] : ["producer", "consumer"]
            for side in sides {
                if let digest = row[side + "_member_sha256"], digest != LocalMaxxingRuntimeUsePlan.sha256(resource.data) { continue }
                let declaration = "export " + row[side + "_source"]!
                guard source.components(separatedBy: declaration).count == 2 else { continue }
                let symbol = row[side + "_symbol"]!
                additions += "\n;\(symbol)=\(key(plan)).register('\(row["id"]!)','\(side)',\(symbol));\n"
            }
        }
        guard !additions.isEmpty else { return resource }
        // Index.load has already verified the complete member preimage. Only
        // this verification WebView receives wrappers; no cache file is written.
        return LocalMaxxingRuntimeResource(data: Data((source + additions).utf8), mimeType: resource.mimeType, encoding: resource.encoding)
    }
    static func key(_ plan: LocalMaxxingRuntimeUsePlan) -> String {
        "__lmx_consumer_" + plan.planSHA256
    }

    @MainActor
    static func install(_ plan: LocalMaxxingRuntimeUsePlan, on configuration: WKWebViewConfiguration) throws {
        guard !plan.consumerTrace.isEmpty else { return }
        if plan.consumerTrace.allSatisfy({ ["kernel-business-v1", "kernel-business-v2"].contains($0["profile"] ?? "") }) { return }
        let data = try JSONSerialization.data(withJSONObject: plan.consumerTrace, options: [.sortedKeys])
        let specs = String(decoding: data, as: UTF8.self)
        let name = key(plan)
        let script = """
        (()=>{'use strict';
          const root=globalThis;
          const apply=Reflect.apply, text=Function.prototype.toString;
          const nativeThen=Promise.prototype.then;
          const starts=String.prototype.startsWith;
          const define=Object.defineProperty, descriptor=Object.getOwnPropertyDescriptor, stringify=JSON.stringify;
          const ownKeys=Object.keys, same=Object.is, create=Object.create;
          const specs=\(specs), states=specs.map(s=>({id:s.id,status:'unsupported',completed_calls:0}));
          const producers=create(null),consumers=create(null),depths=specs.map(()=>0);
          const actions=create(null),active=create(null);let activeCount=0;
          const contains=(output,value)=>{
            const queue=[output];let visited=0;
            while(queue.length&&visited++<256){const item=queue[queue.length-1];queue.length--;if(same(item,value))return true;
              if(item&&typeof item==='object'){const keys=ownKeys(item);for(let k=0;k<keys.length&&k<64;k++){
                const d=descriptor(item,keys[k]);if(d&&'value'in d)queue[queue.length]=d.value;}}}
            return false;
          };
          const register=(id,side,fn)=>{
            for(let i=0;i<specs.length;i++){
              const s=specs[i],r=states[i];if(s.id!==id)continue;
              if((side!=='producer'&&side!=='consumer'&&!(side==='action'&&s.profile==='feature-components-v1'))||typeof fn!=='function'||apply(text,fn,[])!==s[side+'_source'])return fn;
              if(s.profile==='feature-components-v1'){
                const ready=j=>{if(producers[j]&&actions[j]&&consumers[j])states[j].status='installed';};
                if(side==='action'||side==='producer'&&s.component_kind==='action'){
                  for(let j=0;j<specs.length;j++)if(specs[j].profile===s.profile&&specs[j].action_source===s.action_source&&
                      specs[j].action_member_sha256===s.action_member_sha256){actions[j]=fn;
                    if(specs[j].component_kind==='action')producers[j]=fn;ready(j);}return fn;
                }
                if(side==='producer'){
                  const members=[];
                  for(let j=0;j<specs.length;j++)if(specs[j].profile===s.profile&&specs[j].component_kind==='helper'&&
                      specs[j].producer_source===s.producer_source&&specs[j].producer_member_sha256===s.producer_member_sha256)members[members.length]=j;
                  if(producers[i])return fn;
                  const wrapper=function(...args){const value=apply(fn,this,args);
                    for(let k=0;k<activeCount;k++){const frame=active[k];for(let m=0;m<members.length;m++){
                      const j=members[m];if(frame.matched[j]){const values=frame.values[j]||(frame.values[j]=[]);
                        if(values.length<256)values[values.length]=value;}}}return value;};
                  for(let m=0;m<members.length;m++){const j=members[m];producers[j]=wrapper;ready(j);}return wrapper;
                }
                if(consumers[i])return fn;
                const members=[];
                for(let j=0;j<specs.length;j++)if(specs[j].profile===s.profile&&specs[j].consumer_source===s.consumer_source&&
                    specs[j].consumer_member_sha256===s.consumer_member_sha256)members[members.length]=j;
                const wrapper=function(...args){
                  const frame={matched:create(null),values:create(null)};
                  for(let m=0;m<members.length;m++){const j=members[m],spec=specs[j],d=args[1]&&descriptor(args[1],spec.action_symbol);
                    if(args[0]===spec.feature_id&&args[2]===spec.action_symbol&&d&&d.value===actions[j]&&
                        typeof d.value==='function'&&apply(text,d.value,[])===spec.action_source)frame.matched[j]=true;}
                  active[activeCount++]=frame;let result;
                  try{result=apply(fn,this,args);}finally{delete active[--activeCount];}
                  try{apply(nativeThen,result,[output=>{for(let m=0;m<members.length;m++){const j=members[m];
                    if(!frame.matched[j]||states[j].status!=='installed')continue;
                    let observed=specs[j].component_kind==='action';const values=frame.values[j]||[];
                    for(let k=0;k<values.length&&!observed;k++)observed=contains(output,values[k]);
                    if(observed&&states[j].completed_calls<1000000)states[j].completed_calls++;}},()=>{}]);}catch(_){}return result;
                };
                for(let m=0;m<members.length;m++){const j=members[m];consumers[j]=wrapper;ready(j);}return wrapper;
              }
              if(s.profile==='feature-actions-v1'){
                if(side==='producer'){
                  if(!producers[i])producers[i]=fn;
                  if(consumers[i])r.status='installed';
                  return fn;
                }
                if(side!=='consumer'||consumers[i])return fn;
                const members=[];
                for(let j=0;j<specs.length;j++)if(specs[j].profile==='feature-actions-v1'&&
                    specs[j].consumer_source===s.consumer_source&&specs[j].consumer_member_sha256===s.consumer_member_sha256)members[members.length]=j;
                const wrapper=function(...args){
                  const matched=[];
                  for(let m=0;m<members.length;m++){const j=members[m],spec=specs[j],candidate=args[1]&&descriptor(args[1],spec.producer_symbol);
                    if(args[0]===spec.feature_id&&args[2]===spec.producer_symbol&&candidate&&
                      candidate.value===producers[j]&&typeof candidate.value==='function'&&
                      apply(text,candidate.value,[])===spec.producer_source)matched[matched.length]=j;}
                  const result=apply(fn,this,args);
                  if(matched.length){try{apply(nativeThen,result,[()=>{for(let m=0;m<matched.length;m++){const j=matched[m];if(states[j].completed_calls<1000000)states[j].completed_calls++;}},()=>{}]);}catch(_){}}
                  return result;
                };
                // A single dispatcher can serve several independently bound
                // actions: later wrappers compose, while each counts its own
                // exact action only. The original source remains the authority.
                for(let m=0;m<members.length;m++){const j=members[m];consumers[j]=wrapper;if(producers[j])states[j].status='installed';}return wrapper;
              }
              if(side==='producer'){
                if(producers[i])return fn;
                producers[i]=function(...args){
                  const attributed=depths[i]>0,v=apply(fn,this,args);
                  if(attributed){
                    const complete=()=>{if(r.completed_calls<1000000)r.completed_calls++;};
                    if(apply(starts,s.producer_source,['async function '])){
                      // Only captured native Promise settlement counts. Never
                      // keep consumer depth alive across unrelated async work.
                      try{apply(nativeThen,v,[complete,()=>{}]);}catch(_){}
                    }else complete();
                  }
                  return v;
                };
              }else{
                if(consumers[i])return fn;
                consumers[i]=function(...args){depths[i]++;try{return apply(fn,this,args);}finally{depths[i]--;}};
              }
              const wrapper=side==='producer'?producers[i]:consumers[i];
              define(wrapper,'name',{value:fn.name,configurable:true});
              define(wrapper,'length',{value:fn.length,configurable:true});
              if(producers[i]&&consumers[i])r.status='installed';
              return wrapper;
            }
            return fn;
          };
          let installed=false;
          const entry=()=>{
            if(!installed){installed=true;
              const symbols=[];
              for(let i=0;i<specs.length;i++){
                const s=specs[i],r=states[i];
                if(s.profile==='feature-actions-v1'||s.profile==='feature-components-v1')continue;
                if(producers[i]&&consumers[i])continue;
                let overlap=false;for(let j=0;j<symbols.length;j++)if(symbols[j]===s.producer_symbol||symbols[j]===s.consumer_symbol)overlap=true;
                if(overlap)continue;
                const p=root[s.producer_symbol],c=root[s.consumer_symbol];
                if(typeof p!=='function'||typeof c!=='function')continue;
                if(apply(text,p,[])!==s.producer_source||apply(text,c,[])!==s.consumer_source)continue;
                const pd=descriptor(root,s.producer_symbol);
                const cd=descriptor(root,s.consumer_symbol);
                if(!pd?.writable||!cd?.writable)continue;
                const producer=register(s.id,'producer',p),consumer=register(s.id,'consumer',c);
                try{
                  define(root,s.producer_symbol,{value:producer,writable:false,configurable:false});
                  define(root,s.consumer_symbol,{value:consumer,writable:false,configurable:false});
                  symbols[symbols.length]=s.producer_symbol;symbols[symbols.length]=s.consumer_symbol;r.status='installed';
                }catch(_){r.status='unsupported';}
              }
            }
            let out='{"profile":'+stringify(specs.length&&(specs[0].profile==='feature-actions-v1'||specs[0].profile==='feature-components-v1')?specs[0].profile:'scoped-call-v3')+',"rows":[';
            for(let i=0;i<states.length;i++){const r=states[i];if(i)out+=',';out+='{"id":'+stringify(r.id)+',"status":'+stringify(r.status)+',"completed_calls":'+r.completed_calls+'}';}
            return out+']}';
          };
          define(entry,'register',{value:register,writable:false,configurable:false});
          define(root,'\(name)',{value:entry,writable:false,configurable:false});
        })();
        """
        configuration.userContentController.addUserScript(WKUserScript(source: script,
            injectionTime: .atDocumentStart, forMainFrameOnly: true))
    }

    @MainActor
    static func delta(_ plan: LocalMaxxingRuntimeUsePlan, from webView: WKWebView, before: String?) async throws -> String? {
        return try deltaValues(before: before, after: await read(plan, from: webView))
    }

    static func deltaValues(before: String?, after: String?) throws -> String? {
        guard let before, let after,
              let old = try JSONSerialization.jsonObject(with: Data(before.utf8)) as? [String: Any],
              var next = try JSONSerialization.jsonObject(with: Data(after.utf8)) as? [String: Any],
              let previous = old["rows"] as? [[String: Any]],
              var rows = next["rows"] as? [[String: Any]], rows.count == previous.count else { return nil }
        for index in rows.indices {
            guard let initial = previous[index]["completed_calls"] as? Int,
                  let final = rows[index]["completed_calls"] as? Int, final >= initial else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
            rows[index]["completed_calls"] = final - initial
        }
        next["rows"] = rows
        return String(decoding: try JSONSerialization.data(withJSONObject: next, options: [.sortedKeys]), as: UTF8.self)
    }

    @MainActor
    static func read(_ plan: LocalMaxxingRuntimeUsePlan, from webView: WKWebView) async throws -> String? {
        guard !plan.consumerTrace.isEmpty else { return nil }
        let result = try await webView.callAsyncJavaScript("return \(key(plan))();",
            arguments: [:], in: nil, contentWorld: .page)
        guard let text = result as? String, text.utf8.count <= 4096 else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return text
    }
}
