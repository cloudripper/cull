/** Shared parts of the example queries. */

import cpp
import semmle.code.cpp.controlflow.Guards

/**
 * Holds if `use` is a read of a variable that a comparison on every path to
 * it bounds from above: the check the queries treat as a sanitizer.
 */
predicate boundedAbove(VariableAccess use) {
  exists(GuardCondition g, VariableAccess checked |
    checked.getTarget() = use.getTarget() and
    g.ensuresLt(checked, _, _, use.getBasicBlock(), true)
  )
}
