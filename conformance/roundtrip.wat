;; Known, local identity transform. Each invocation receives a fresh instance.
(component
  (core module $transform
    (memory (export "memory") 1 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 1024)
    (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
      i32.const 0 i32.const 0 i32.store
      i32.const 4 local.get $ptr i32.store
      i32.const 8 local.get $len i32.store
      i32.const 0))
  (core instance $i (instantiate $transform))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (alias core export $i "evaluate" (core func $evaluate))
  (func (export "evaluate") (param "input" (list u8))
        (result (result (list u8) (error string)))
    (canon lift (core func $evaluate)
        (memory $mem) (realloc $realloc))))
