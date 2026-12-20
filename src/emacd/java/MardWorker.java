import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.util.*;
import soot.*;
import soot.jimple.*;
import soot.jimple.infoflow.android.SetupApplication;
import soot.jimple.infoflow.android.config.SootConfigForAndroid;
import soot.jimple.infoflow.android.InfoflowAndroidConfiguration;
import soot.jimple.infoflow.android.axml.AXmlNode;
import soot.jimple.infoflow.android.manifest.ProcessManifest;
import soot.jimple.infoflow.results.InfoflowResults;
import soot.jimple.infoflow.results.DataFlowResult;
import soot.jimple.toolkits.callgraph.Edge;
import soot.jimple.infoflow.android.axml.AXmlAttribute;
import soot.options.Options;
import soot.tagkit.BytecodeOffsetTag;
import soot.toolkits.graph.BriefUnitGraph;
import soot.toolkits.scalar.SimpleLocalDefs;

public class MardWorker {
    static final Gson JSON = new GsonBuilder().serializeNulls().disableHtmlEscaping().create();
    static final Set<String> COMPONENTS = new HashSet<>(Arrays.asList("activity", "activity-alias", "service", "receiver", "provider"));
    static final int SITE_LIMIT = 450000;
    static final int EDGE_LIMIT = 300000;

    static Map<String, Object> record(Object... fields) {
        Map<String, Object> data = new LinkedHashMap<>();
        for (int i = 0; i < fields.length; i += 2) data.put((String) fields[i], fields[i + 1]);
        return data;
    }

    static Object attr(AXmlNode node, String name) {
        AXmlAttribute<?> value = node.getAttribute(name);
        return value == null ? null : value.getValue();
    }

    static String qualified(String name, String pkg) {
        if (name == null) return null;
        if (name.startsWith(".")) return pkg + name;
        return name.contains(".") ? name : pkg + "." + name;
    }

    static Map<String, Object> profile(String apk) throws Exception {
        try (ProcessManifest manifest = new ProcessManifest(apk)) {
            String pkg = manifest.getPackageName();
            List<Object> components = new ArrayList<>();
            for (AXmlNode app : manifest.getManifest().getChildrenWithTag("application")) {
                for (AXmlNode node : app.getChildren()) {
                    if (!COMPONENTS.contains(node.getTag()) || !node.isIncluded()) continue;
                    List<Object> filters = new ArrayList<>();
                    for (AXmlNode filter : node.getChildrenWithTag("intent-filter")) {
                        List<Object> parts = new ArrayList<>();
                        for (AXmlNode child : filter.getChildren()) {
                            Map<String, Object> values = new TreeMap<String, Object>();
                            child.getAttributes().forEach((key, value) -> values.put(key, value.getValue()));
                            parts.add(record("kind", child.getTag(), "attributes", values));
                        }
                        filters.add(parts);
                    }
                    Object name = attr(node, "name");
                    Object target = attr(node, "targetActivity");
                    components.add(record("kind", node.getTag(), "name",
                        qualified(name instanceof String ? (String) name : null, pkg),
                        "target_activity", qualified(target instanceof String ? (String) target : null, pkg),
                        "exported_declared", attr(node, "exported"), "permission", attr(node, "permission"),
                        "enabled_declared", attr(node, "enabled"), "application_enabled_declared", attr(app, "enabled"),
                        "application_permission", attr(app, "permission"), "intent_filters", filters));
                }
            }
            return record("package", pkg, "min_sdk", manifest.getMinSdkVersion(),
                "target_sdk", manifest.getTargetSdkVersion(), "permissions",
                new TreeSet<>(manifest.getPermissions()), "components", components);
        }
    }

    static Integer offset(Unit unit) {
        if (unit == null) return null;
        soot.tagkit.Tag tag = unit.getTag("BytecodeOffsetTag");
        return tag instanceof BytecodeOffsetTag ? ((BytecodeOffsetTag) tag).getBytecodeOffset() : null;
    }

    static String brief(Object item) {
        String text = String.valueOf(item);
        return text.length() > 280 ? text.substring(0, 280) : text;
    }

    static Map<String, Object> point(SootMethod method, Unit unit) {
        String callee = null;
        if (unit instanceof Stmt && ((Stmt) unit).containsInvokeExpr())
            callee = ((Stmt) unit).getInvokeExpr().getMethodRef().getSignature();
        return record("caller", method == null ? null : method.getSignature(), "callee", callee,
            "owner", method == null ? null : method.getDeclaringClass().getName(),
            "offset", offset(unit), "statement", brief(unit));
    }

    static void loadBodies(String apk, String platform) {
        Options o = Options.v();
        o.set_src_prec(Options.src_prec_apk);
        o.set_process_dir(Collections.singletonList(apk));
        o.set_force_android_jar(platform);
        o.set_process_multiple_dex(true);
        o.set_allow_phantom_refs(true);
        o.set_ignore_resolution_errors(true);
        o.set_output_format(Options.output_format_none);
        o.set_keep_offset(true);
        Scene.v().loadNecessaryClasses();
    }

    static Map<String, Object> index(String apk, String platform) throws Exception {
        Map<String, Object> prof = profile(apk);
        loadBodies(apk, platform);
        List<Object> sites = new ArrayList<>();
        int skipped = 0;
        for (SootClass cls : new ArrayList<>(Scene.v().getApplicationClasses())) {
            for (SootMethod method : new ArrayList<>(cls.getMethods())) {
                if (!method.isConcrete()) continue;
                Body body;
                try { body = method.retrieveActiveBody(); }
                catch (RuntimeException err) { skipped++; continue; }
                int ordinal = 0;
                for (Unit unit : body.getUnits()) {
                    int index = ordinal++;
                    if (!(unit instanceof Stmt) || !((Stmt) unit).containsInvokeExpr()) continue;
                    Stmt stmt = (Stmt) unit;
                    Map<String, Object> site = point(method, stmt);
                    site.put("ordinal", index);
                    site.put("invoke_kind", stmt.getInvokeExpr().getClass().getSimpleName());
                    List<Object> arguments = new ArrayList<>();
                    for (Value value : stmt.getInvokeExpr().getArgs()) {
                        arguments.add(record("kind", value instanceof Constant ? "constant" : "value",
                            "value", brief(value)));
                    }
                    site.put("arguments", arguments);
                    sites.add(site);
                    if (sites.size() >= SITE_LIMIT)
                        return record("status", "PARTIAL", "profile", prof, "sites", sites,
                            "skipped_bodies", skipped, "limit", "SITE_LIMIT");
                }
            }
        }
        return record("status", skipped > 0 ? "PARTIAL" : "SUCCESS", "profile", prof,
            "sites", sites, "skipped_bodies", skipped);
    }

    static SetupApplication application(String apk, String platform, int seconds) {
        InfoflowAndroidConfiguration cfg = new InfoflowAndroidConfiguration();
        cfg.getAnalysisFileConfig().setTargetAPKFile(apk);
        cfg.getAnalysisFileConfig().setAndroidPlatformDir(platform);
        cfg.setMergeDexFiles(true);
        cfg.setDataFlowTimeout(seconds);
        cfg.getCallbackConfig().setCallbackAnalysisTimeout(Math.max(5, seconds / 3));
        cfg.getPathConfiguration().setPathReconstructionTimeout(Math.max(5, seconds / 3));
        SetupApplication app = new SetupApplication(cfg);
        SootConfigForAndroid defaults = new SootConfigForAndroid();
        app.setSootConfig((options, config) -> {
            defaults.setSootOptions(options, config);
            options.set_keep_offset(true);
            options.set_allow_phantom_refs(true);
        });
        return app;
    }

    static Map<String, Object> graph(String apk, String platform, int seconds) {
        application(apk, platform, seconds).constructCallgraph();
        List<Object> edges = new ArrayList<>();
        int unresolved = 0;
        for (Edge edge : Scene.v().getCallGraph()) {
            SootMethod source = edge.src();
            SootMethod target = edge.tgt();
            if (source == null || target == null || !source.isDeclared() || !target.isDeclared()) {
                unresolved++;
                continue;
            }
            SootClass targetClass = target.getDeclaringClass();
            if (targetClass == null) {
                unresolved++;
                continue;
            }
            if (!targetClass.isApplicationClass()) continue;
            edges.add(record("src", source.getSignature(), "dst", target.getSignature(),
                "kind", edge.kind().toString(), "site", point(source, edge.srcUnit())));
            if (edges.size() >= EDGE_LIMIT)
                return record("status", "PARTIAL", "edges", edges, "limit", "EDGE_LIMIT",
                    "unresolved_edges", unresolved);
        }
        return record("status", unresolved == 0 ? "SUCCESS" : "PARTIAL", "edges", edges,
            "coverage", "modeled_android_callbacks_and_static_call_graph", "unresolved_edges", unresolved);
    }

    static Map<String, Object> flow(String apk, String platform, String rules, int seconds) throws Exception {
        SetupApplication app = application(apk, platform, seconds);
        List<Object> flows = new ArrayList<>();
        boolean[] hasHandler = {false};
        app.addResultsAvailableHandler((cfg, results) -> {
            hasHandler[0] = true;
            Set<DataFlowResult> resultSet = results.getResultSet();
            if (resultSet == null) return;
            for (DataFlowResult result : resultSet) {
                if (flows.size() >= 10000) break;
                Stmt source = result.getSource().getStmt();
                Stmt sink = result.getSink().getStmt();
                if (source == null || sink == null) continue;
                Stmt[] path = result.getSource().getPath();
                List<Object> nodes = new ArrayList<>();
                if (path != null) {
                    for (int i = 0; i < Math.min(path.length, 64); i++) {
                        nodes.add(point(cfg.getMethodOf(path[i]), path[i]));
                    }
                }
                flows.add(record("source", point(cfg.getMethodOf(source), source),
                    "sink", point(cfg.getMethodOf(sink), sink), "path_nodes", nodes,
                    "path_nodes_available", path != null && path.length > 0,
                    "path_nodes_truncated", path != null && path.length > 64));
            }
        });
        InfoflowResults results = app.runInfoflow(rules);
        if (results == null)
            return record("status", "PARTIAL", "flows", flows, "limit", "NO_RESULT_OBJECT");
        int termination = results.getTerminationState();
        Set<DataFlowResult> resultSet = results.getResultSet();
        int returned = resultSet == null ? 0 : resultSet.size();
        boolean complete = termination == 0 && (results.getExceptions() == null || results.getExceptions().isEmpty())
            && (hasHandler[0] || returned == 0) && flows.size() < 10000;
        return record("status", complete ? "SUCCESS" : "PARTIAL", "flows", flows,
            "termination", termination, "exception_count", results.getExceptions() == null ? 0 : results.getExceptions().size(),
            "unexported_results", Math.max(0, returned - flows.size()),
            "coverage", "static_possible_paths_under_configured_source_sink_rules");
    }

    static Map<String, Object> context(String apk, String platform, String caller, int ordinal, int cap) {
        return context(apk, platform, caller, ordinal, cap, -1);
    }

    static Map<String, Object> context(String apk, String platform, String caller, int ordinal, int cap, int windowStart) {
        if (cap < 1 || windowStart < -1)
            return record("status", "UNSUPPORTED", "reason", "INVALID_CONTEXT_WINDOW");
        loadBodies(apk, platform);
        SootMethod method = Scene.v().grabMethod(caller);
        if (method == null || !method.isConcrete())
            return record("status", "UNSUPPORTED", "reason", "METHOD_UNAVAILABLE");
        Body body = method.retrieveActiveBody();
        List<Unit> units = new ArrayList<>(body.getUnits());
        if (ordinal < 0 || ordinal >= units.size())
            return record("status", "UNSUPPORTED", "reason", "UNIT_UNAVAILABLE");
        BriefUnitGraph graph = new BriefUnitGraph(body);
        int from = windowStart < 0 ? Math.max(0, ordinal - cap / 2) : windowStart;
        if (from >= units.size())
            return record("status", "UNSUPPORTED", "reason", "WINDOW_OUT_OF_RANGE");
        int to = Math.min(units.size(), from + cap);
        if (windowStart < 0) from = Math.max(0, to - cap);
        List<Object> nodes = new ArrayList<>();
        for (int i = from; i < to; i++) {
            Unit unit = units.get(i);
            List<Integer> successors = new ArrayList<>();
            for (Unit next : graph.getSuccsOf(unit)) successors.add(units.indexOf(next));
            List<Integer> predecessors = new ArrayList<>();
            for (Unit previous : graph.getPredsOf(unit)) predecessors.add(units.indexOf(previous));
            nodes.add(record("ordinal", i, "offset", offset(unit), "statement", brief(unit),
                "successors", successors, "predecessors", predecessors, "target", i == ordinal));
        }
        return record("status", from == 0 && to == units.size() ? "SUCCESS" : "PARTIAL", "caller", caller,
            "target_ordinal", ordinal, "nodes", nodes, "method_unit_count", units.size(),
            "truncated", nodes.size() < units.size(), "coverage", "intraprocedural_brief_cfg",
            "window_start", from, "window_end_exclusive", to, "node_limit", cap,
            "target_in_window", ordinal >= from && ordinal < to);
    }

    static Map<String, Object> slice(String apk, String platform, String caller, int ordinal,
                                    String target, int argument, int cap) {
        loadBodies(apk, platform);
        SootMethod method = Scene.v().grabMethod(caller);
        if (method == null || !method.isConcrete()) return record("status", "UNSUPPORTED", "reason", "METHOD_UNAVAILABLE");
        Body body = method.retrieveActiveBody();
        List<Unit> units = new ArrayList<>(body.getUnits());
        if (ordinal < 0 || ordinal >= units.size()) return record("status", "UNSUPPORTED", "reason", "UNIT_UNAVAILABLE");
        Unit unit = units.get(ordinal);
        if (!(unit instanceof Stmt) || !((Stmt) unit).containsInvokeExpr())
            return record("status", "UNSUPPORTED", "reason", "UNIT_NOT_INVOKE");
        InvokeExpr invoke = ((Stmt) unit).getInvokeExpr();
        if (!target.equals(invoke.getMethodRef().getSignature()) || argument < 0 || argument >= invoke.getArgCount())
            return record("status", "UNSUPPORTED", "reason", "CALLSITE_OR_ARGUMENT_MISMATCH");
        SimpleLocalDefs defs = new SimpleLocalDefs(new BriefUnitGraph(body));
        List<Object> nodes = new ArrayList<>();
        Deque<Map.Entry<Value, Unit>> work = new ArrayDeque<>();
        Set<Map.Entry<Value, Unit>> visited = new HashSet<>();
        work.add(new AbstractMap.SimpleImmutableEntry<>(invoke.getArg(argument), unit));
        boolean boundary = false;
        while (!work.isEmpty() && nodes.size() < cap) {
            Map.Entry<Value, Unit> current = work.removeFirst();
            if (!visited.add(current)) continue;
            Value value = current.getKey();
            if (!(value instanceof Local)) {
                boundary |= !(value instanceof Constant);
                nodes.add(record("value", brief(value), "at_ordinal", units.indexOf(current.getValue()),
                    "kind", value instanceof Constant ? "constant" : "unresolved_boundary"));
                continue;
            }
            List<Unit> origins = defs.getDefsOfAt((Local) value, current.getValue());
            if (origins.isEmpty()) boundary = true;
            for (Unit origin : origins) {
                if (nodes.size() >= cap) { boundary = true; break; }
                nodes.add(record("value", brief(value), "definition", brief(origin),
                    "definition_ordinal", units.indexOf(origin), "offset", offset(origin)));
                if (origin instanceof DefinitionStmt) {
                    Value rhs = ((DefinitionStmt) origin).getRightOp();
                    if (rhs instanceof Local || rhs instanceof Constant) work.add(new AbstractMap.SimpleImmutableEntry<>(rhs, origin));
                    else {
                        boundary |= rhs instanceof InvokeExpr || rhs instanceof FieldRef || rhs instanceof IdentityRef;
                        for (ValueBox box : rhs.getUseBoxes()) work.add(new AbstractMap.SimpleImmutableEntry<>(box.getValue(), origin));
                    }
                }
            }
        }
        return record("status", work.isEmpty() && !boundary ? "SUCCESS" : "PARTIAL",
            "nodes", nodes, "coverage", "intraprocedural_backward_reaching_definitions",
            "argument", argument, "truncated", !work.isEmpty());
    }


    static Map<String,Object> webArgument(Value value, Unit at, SimpleLocalDefs defs, List<Unit> units) {
        List<Object> origins = new ArrayList<>();
        Set<String> constants = new LinkedHashSet<>(), fieldReferences = new LinkedHashSet<>();
        Deque<Map.Entry<Value,Unit>> todo = new ArrayDeque<>();
        Set<Map.Entry<Value,Unit>> seen = new HashSet<>();
        todo.add(new AbstractMap.SimpleImmutableEntry<>(value,at));
        boolean unresolved = false;
        while (!todo.isEmpty()) {
            Map.Entry<Value,Unit> item = todo.removeFirst();
            if (!seen.add(item)) continue;
            Value v=item.getKey();
            if (v instanceof Constant) { constants.add(v instanceof StringConstant ? ((StringConstant)v).value : v.toString()); continue; }
            if (!(v instanceof Local)) { if (v instanceof FieldRef) fieldReferences.add(((FieldRef)v).getFieldRef().getSignature()); unresolved=true; origins.add(record("expression",v.toString(),"kind","unresolved_boundary")); continue; }
            List<Unit> definitions=defs.getDefsOfAt((Local)v,item.getValue());
            if (definitions.isEmpty()) unresolved=true;
            for (Unit definition:definitions) {
                origins.add(record("ordinal",units.indexOf(definition),"offset",offset(definition),"statement",definition.toString()));
                if (definition instanceof DefinitionStmt) {
                    Value rhs=((DefinitionStmt)definition).getRightOp();
                    if (rhs instanceof CastExpr) rhs=((CastExpr)rhs).getOp();
                    if (rhs instanceof Local || rhs instanceof Constant)
                        todo.add(new AbstractMap.SimpleImmutableEntry<>(rhs,definition));
                    else { if (rhs instanceof FieldRef) fieldReferences.add(((FieldRef)rhs).getFieldRef().getSignature()); unresolved=true; origins.add(record("expression",rhs.toString(),"kind",
                        rhs instanceof ParameterRef ? "callback_or_method_parameter" : rhs instanceof FieldRef ? "field_boundary" : "unresolved_expression")); }
                }
            }
        }
        return record("expression",value.toString(),"constant_values",new ArrayList<>(constants),
            "definitions",origins,"field_references",new ArrayList<>(fieldReferences),"resolution",unresolved ? "PARTIAL" : "LOCAL_CONSTANTS",
            "scope","intraprocedural_reaching_definitions_not_runtime_values");
    }

    static Map<String,Object> webview(String apk,String platform,String caller,int ordinal,String callee) {
        loadBodies(apk,platform);
        SootMethod target=Scene.v().grabMethod(caller);
        if (target==null || !target.isConcrete()) return record("status","UNSUPPORTED","reason","METHOD_UNAVAILABLE");
        List<Unit> targetUnits=new ArrayList<>(target.retrieveActiveBody().getUnits());
        if (ordinal<0 || ordinal>=targetUnits.size()) return record("status","UNSUPPORTED","reason","UNIT_UNAVAILABLE");
        Unit targetUnit=targetUnits.get(ordinal);
        if (!(targetUnit instanceof Stmt) || !((Stmt)targetUnit).containsInvokeExpr() ||
                !callee.equals(((Stmt)targetUnit).getInvokeExpr().getMethodRef().getSignature()))
            return record("status","UNSUPPORTED","reason","CALLSITE_MISMATCH");
        Set<String> owners=new LinkedHashSet<>(),clients=new LinkedHashSet<>();
        Map<SootMethod,Body> bodies=new LinkedHashMap<>(); int skipped=0;
        for (SootClass cls:new ArrayList<>(Scene.v().getApplicationClasses())) {
            for (SootMethod method:new ArrayList<>(cls.getMethods())) {
                if (!method.isConcrete()) continue;
                Body body;
                try { body=method.retrieveActiveBody(); } catch (RuntimeException error) { skipped++; continue; }
                bodies.put(method,body);
                for (Unit u:body.getUnits()) if (u instanceof Stmt && ((Stmt)u).containsInvokeExpr()) {
                    InvokeExpr invoke=((Stmt)u).getInvokeExpr();
                    String owner=invoke.getMethodRef().declaringClass().getName(),name=invoke.getMethodRef().name();
                    if (owner.equals("android.webkit.WebView") || owner.equals("android.webkit.WebSettings")) owners.add(cls.getName());
                    if (Arrays.asList("setWebViewClient","setWebChromeClient","setDownloadListener","addJavascriptInterface").contains(name))
                        for (Value argument:invoke.getArgs()) if (argument.getType() instanceof RefType) clients.add(argument.getType().toString());
                }
            }
        }
        List<Object> fieldAssignments=new ArrayList<>();
        for (Map.Entry<SootMethod,Body> entry:bodies.entrySet()) {
            if (!owners.contains(entry.getKey().getDeclaringClass().getName()) && !clients.contains(entry.getKey().getDeclaringClass().getName())) continue;
            List<Unit> units=new ArrayList<>(entry.getValue().getUnits());
            SimpleLocalDefs defs=new SimpleLocalDefs(new BriefUnitGraph(entry.getValue()));
            for (int i=0;i<units.size();i++) if (units.get(i) instanceof AssignStmt) {
                AssignStmt assign=(AssignStmt)units.get(i);
                if (!(assign.getLeftOp() instanceof FieldRef)) continue;
                Map<String,Object> value=webArgument(assign.getRightOp(),assign,defs,units);
                if (((List<?>)value.get("constant_values")).isEmpty()) continue;
                fieldAssignments.add(record("field_signature",((FieldRef)assign.getLeftOp()).getFieldRef().getSignature(),
                    "caller",entry.getKey().getSignature(),"ordinal",i,"offset",offset(assign),
                    "statement",assign.toString(),"value",value,"scope","observed_field_write_not_object_sensitive_runtime_value"));
            }
        }
        List<Object> settings=new ArrayList<>(),navigation=new ArrayList<>(),bindings=new ArrayList<>(),
            callbacks=new ArrayList<>(),related=new ArrayList<>();
        Set<String> callbackNames=new HashSet<>(Arrays.asList("shouldOverrideUrlLoading","shouldInterceptRequest","onPageStarted",
            "onPageFinished","onReceivedError","onReceivedSslError","onShowFileChooser","onDownloadStart","onPermissionRequest","onJsPrompt","onJsAlert","onGeolocationPermissionsShowPrompt","onProgressChanged"));
        for (Map.Entry<SootMethod,Body> entry:bodies.entrySet()) {
            SootMethod method=entry.getKey(); String owner=method.getDeclaringClass().getName();
            if (!owners.contains(owner) && !clients.contains(owner)) continue;
            Body body=entry.getValue(); List<Unit> units=new ArrayList<>(body.getUnits());
            SimpleLocalDefs defs=new SimpleLocalDefs(new BriefUnitGraph(body));
            boolean callback=clients.contains(owner) && !method.isConstructor();
            if (callback || callbackNames.contains(method.getName())) {
                List<Object> nodes=new ArrayList<>();
                for (int i=0;i<units.size();i++) nodes.add(record("ordinal",i,"offset",offset(units.get(i)),"statement",units.get(i).toString()));
                callbacks.add(record("caller",method.getSignature(),"method_unit_count",units.size(),"nodes",nodes,
                    "relation",callbackNames.contains(method.getName()) ? "declared_callback_on_statically_bound_client_class" : "helper_on_statically_bound_client_class",
                    "runtime_invocation","UNPROVEN"));
            }
            for (int i=0;i<units.size();i++) {
                Unit u=units.get(i);
                if (!(u instanceof Stmt) || !((Stmt)u).containsInvokeExpr()) continue;
                InvokeExpr invoke=((Stmt)u).getInvokeExpr();
                String cls=invoke.getMethodRef().declaringClass().getName(),name=invoke.getMethodRef().name();
                boolean configuration=cls.equals("android.webkit.WebSettings") && name.startsWith("set");
                boolean nav=cls.equals("android.webkit.WebView") && Arrays.asList("loadUrl","postUrl","loadData","loadDataWithBaseURL","evaluateJavascript").contains(name);
                boolean binding=cls.equals("android.webkit.WebView") && Arrays.asList("setWebViewClient","setWebChromeClient","setDownloadListener","addJavascriptInterface","removeJavascriptInterface").contains(name);
                if (!(configuration || nav || binding || callback)) continue;
                List<Object> arguments=new ArrayList<>();
                for (Value argument:invoke.getArgs()) {
                    Map<String,Object> resolved=webArgument(argument,u,defs,units);
                    List<Object> candidates=new ArrayList<>();
                    for (Object field:(List<?>)resolved.get("field_references"))
                        for (Object write:fieldAssignments)
                            if (field.equals(((Map<?,?>)write).get("field_signature"))) candidates.add(write);
                    resolved.put("static_field_candidates",candidates);
                    arguments.add(resolved);
                }
                Map<String,Object> row=record("caller",method.getSignature(),"ordinal",i,"offset",offset(u),
                    "callee",invoke.getMethodRef().getSignature(),"statement",u.toString(),"arguments",arguments,
                    "receiver",invoke instanceof InstanceInvokeExpr ? ((InstanceInvokeExpr)invoke).getBase().toString() : null,
                    "runtime_execution","UNPROVEN");
                if (configuration) settings.add(row);
                if (nav) navigation.add(row);
                if (binding) bindings.add(row);
                if (callback) related.add(row);
            }
        }
        return record("status","PARTIAL","target",record("caller",caller,"ordinal",ordinal,"callee",callee,"offset",offset(targetUnit)),
            "configuration_calls",settings,"navigation_calls",navigation,"client_bindings",bindings,
            "callback_methods",callbacks,"related_calls",related,"field_assignments",fieldAssignments,"skipped_bodies",skipped,
            "coverage","complete_matching_method_bodies_and_statically_bound_client_classes",
            "remote_content","UNRESOLVED","runtime_execution","UNPROVEN","object_aliasing","LOCAL_RECEIVER_NAMES_ONLY",
            "coverage_gaps",Arrays.asList("UNRESOLVED_REMOTE_CONTENT","STATIC_WEBVIEW_NOT_RUNTIME","WEBVIEW_RECEIVER_ALIASING_PARTIAL"));
    }

    public static void main(String[] args) throws Exception {
        Map<String, Object> result;
        try {
            switch (args[0]) {
                case "index":
                    result = index(args[1], args[2]);
                    break;
                case "graph":
                    result = graph(args[1], args[2], Integer.parseInt(args[4]));
                    break;
                case "flow":
                    result = flow(args[1], args[2], args[4], Integer.parseInt(args[5]));
                    break;
                case "slice":
                    result = slice(args[1], args[2], args[4], Integer.parseInt(args[5]), args[6],
                        Integer.parseInt(args[7]), Integer.parseInt(args[8]));
                    break;
                case "webview":
                    result = webview(args[1],args[2],args[4],Integer.parseInt(args[5]),args[6]);
                    break;
                case "context":
                    result = context(args[1], args[2], args[4], Integer.parseInt(args[5]),
                        Integer.parseInt(args[6]), args.length > 7 ? Integer.parseInt(args[7]) : -1);
                    break;
                default:
                    throw new IllegalArgumentException("Unknown worker operation");
            }
        } catch (Exception | LinkageError error) {
            error.printStackTrace(System.err);
            result = record("status", "ERROR", "error_type", error.getClass().getSimpleName(), "error", brief(error.getMessage()));
            Files.write(Paths.get(args[3]), JSON.toJson(result).getBytes(StandardCharsets.UTF_8));
            System.exit(2);
            return;
        }
        java.lang.management.OperatingSystemMXBean os = java.lang.management.ManagementFactory.getOperatingSystemMXBean();
        if (os instanceof com.sun.management.OperatingSystemMXBean) {
            long nanos = ((com.sun.management.OperatingSystemMXBean) os).getProcessCpuTime();
            if (nanos >= 0) result.put("cpu_seconds", nanos / 1000000000.0);
        }
        Files.write(Paths.get(args[3]), JSON.toJson(result).getBytes(StandardCharsets.UTF_8));
    }
}
