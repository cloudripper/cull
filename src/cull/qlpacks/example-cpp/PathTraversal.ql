/**
 * @name File path from untrusted input
 * @description Opening a file whose name comes from data the program reads
 *              (a file, a socket) lets that data reach files outside the
 *              intended directory with `../` or an absolute path. Command-line
 *              arguments are not counted: they are the user's own choice.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id cull-example/cpp/path-traversal
 * @tags security
 *       external/cwe/cwe-022
 *       external/cwe/cwe-023
 */

import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.security.FlowSources

/** A call that opens or creates a file, and its file name argument. */
predicate openedPath(FunctionCall call, Expr path) {
  call.getTarget().hasGlobalOrStdName(["fopen", "freopen", "open", "creat"]) and
  path = call.getArgument(0)
  or
  call.getTarget().hasGlobalName("openat") and
  path = call.getArgument(1)
}

/** A call that resolves or vets a path: its result is taken as checked. */
predicate vets(FunctionCall call) {
  call.getTarget().hasGlobalOrStdName(["realpath", "canonicalize_file_name", "basename"])
}

module PathConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node node) { openedPath(_, node.asIndirectExpr()) }

  predicate isBarrier(DataFlow::Node node) {
    exists(FunctionCall c | vets(c) |
      node.asExpr() = c or node.asIndirectExpr() = c or node.asDefiningArgument() = c.getArgument(1)
    )
  }
}

module PathFlow = TaintTracking::Global<PathConfig>;

import PathFlow::PathGraph

from PathFlow::PathNode source, PathFlow::PathNode sink, FunctionCall call
where
  PathFlow::flowPath(source, sink) and
  openedPath(call, sink.getNode().asIndirectExpr())
select sink.getNode(), source, sink,
  "This call to " + call.getTarget().getName() + " opens a path that comes from $@.",
  source.getNode(), source.getNode().(RemoteFlowSource).getSourceType()
