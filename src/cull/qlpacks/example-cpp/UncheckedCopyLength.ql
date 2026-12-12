/**
 * @name Memory copy with an unchecked length from input
 * @description A memory copy whose length comes from untrusted input, with no
 *              upper bound checked on the way, can read or write past the
 *              end of its buffers.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.8
 * @precision medium
 * @id cull-example/cpp/unchecked-copy-length
 * @tags security
 *       external/cwe/cwe-120
 *       external/cwe/cwe-787
 *       external/cwe/cwe-805
 */

import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.security.FlowSources
import Checks

/** A call to a copy function, and its length argument. */
predicate copyLength(FunctionCall call, Expr len) {
  call.getTarget().hasGlobalOrStdName(["memcpy", "memmove", "strncpy", "wmemcpy", "wmemmove"]) and
  len = call.getArgument(2)
}

module CopyLengthConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof FlowSource }

  predicate isSink(DataFlow::Node node) { copyLength(_, node.asExpr()) }

  predicate isBarrier(DataFlow::Node node) { boundedAbove(node.asExpr()) }
}

module CopyLengthFlow = TaintTracking::Global<CopyLengthConfig>;

import CopyLengthFlow::PathGraph

from CopyLengthFlow::PathNode source, CopyLengthFlow::PathNode sink, FunctionCall call
where
  CopyLengthFlow::flowPath(source, sink) and
  copyLength(call, sink.getNode().asExpr())
select sink.getNode(), source, sink,
  "The length of this call to " + call.getTarget().getName() +
    " comes from $@ and is not checked against the buffer.", source.getNode(),
  source.getNode().(FlowSource).getSourceType()
