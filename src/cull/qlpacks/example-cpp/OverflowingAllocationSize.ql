/**
 * @name Integer overflow in an allocation size
 * @description Multiplying or adding an untrusted value into an allocation
 *              size can wrap around, so the allocation is smaller than the
 *              code that fills it expects.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id cull-example/cpp/overflowing-allocation-size
 * @tags security
 *       external/cwe/cwe-190
 *       external/cwe/cwe-680
 */

import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.security.FlowSources
import Checks

/**
 * An addition or multiplication that is, or is inside, an argument of an
 * allocation call. (The allocation model splits `n * sizeof(T)` into a size
 * and a multiplier, so the arguments are read as written.)
 */
predicate sizeArithmetic(AllocationExpr alloc, BinaryArithmeticOperation op) {
  (op instanceof MulExpr or op instanceof AddExpr) and
  op = alloc.(FunctionCall).getAnArgument().getAChild*() and
  not op.isConstant()
}

module AllocSizeConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof FlowSource }

  predicate isSink(DataFlow::Node node) {
    exists(BinaryArithmeticOperation op |
      sizeArithmetic(_, op) and node.asExpr() = op.getAnOperand()
    )
  }

  predicate isBarrier(DataFlow::Node node) { boundedAbove(node.asExpr()) }
}

module AllocSizeFlow = TaintTracking::Global<AllocSizeConfig>;

import AllocSizeFlow::PathGraph

from
  AllocSizeFlow::PathNode source, AllocSizeFlow::PathNode sink, AllocationExpr alloc,
  BinaryArithmeticOperation op
where
  AllocSizeFlow::flowPath(source, sink) and
  sizeArithmetic(alloc, op) and
  sink.getNode().asExpr() = op.getAnOperand()
select op, source, sink,
  "This allocation size uses $@ in arithmetic that can overflow, with no upper bound checked.",
  source.getNode(), source.getNode().(FlowSource).getSourceType()
