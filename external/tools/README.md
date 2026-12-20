# Analysis dependencies

Provide these files here or configure another root using --tools.

| Relative file | Purpose |
|---|---|
| FlowDroidExecutor.jar | FlowDroid, Soot and supporting classes |
| SourcesAndSinks.txt | Configured source/sink signatures |
| android-36/android.jar | Android platform model |

The inspected experiment archive contains FlowDroid 2.10.0, Soot 4.3.0, Gson 2.8.9 and SLF4J 1.7.32. The dependency-assembly recipe uses these versions.

~~~sh
mvn -f tools/dependencies/pom.xml package
~~~

Copy the resulting FlowDroidExecutor.jar here. Supply the Android platform and source/sink rules separately. The recipe is reconstructed from embedded metadata and requires validation before claiming byte-identical reproduction.

MardWorker.java is compiled into the experiment runtime cache. Binary dependencies are excluded from version control.
