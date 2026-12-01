; Independently compiled with LLVM's AArch64 backend. No C library is needed.
target triple = "aarch64-unknown-linux-gnu"

@arm_global = global i64 41, align 8

define i64 @arm_add(i64 %a, i64 %b) {
  %sum = add i64 %a, %b
  ret i64 %sum
}

define i32 @arm_max(i32 %a, i32 %b) {
  %larger = icmp sgt i32 %a, %b
  %value = select i1 %larger, i32 %a, i32 %b
  ret i32 %value
}

define i64 @arm_sum(ptr %data, i64 %count) {
entry:
  %empty = icmp eq i64 %count, 0
  br i1 %empty, label %done, label %loop
loop:
  %index = phi i64 [ 0, %entry ], [ %next, %loop ]
  %sum = phi i64 [ 0, %entry ], [ %acc, %loop ]
  %address = getelementptr i64, ptr %data, i64 %index
  %value = load i64, ptr %address, align 8
  %acc = add i64 %sum, %value
  %next = add i64 %index, 1
  %more = icmp ult i64 %next, %count
  br i1 %more, label %loop, label %done
done:
  %result = phi i64 [ 0, %entry ], [ %acc, %loop ]
  ret i64 %result
}

define i64 @arm_twice(i64 %a) noinline {
  %value = mul i64 %a, 2
  ret i64 %value
}

define i64 @arm_call(i64 %a) noinline {
  %twice = call i64 @arm_twice(i64 %a)
  %value = add i64 %twice, 1
  ret i64 %value
}

define i64 @arm_nine(i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f, i64 %g, i64 %h, i64 %i) {
  %ab = add i64 %a, %b
  %cd = add i64 %c, %d
  %ef = add i64 %e, %f
  %gh = add i64 %g, %h
  %abcd = add i64 %ab, %cd
  %efgh = add i64 %ef, %gh
  %abcdefgh = add i64 %abcd, %efgh
  %all = add i64 %abcdefgh, %i
  ret i64 %all
}

define double @arm_float(double %a, double %b, double %c) {
  %product = fmul double %a, %b
  %result = fadd double %product, %c
  ret double %result
}

define i64 @arm_global_load() {
  %value = load volatile i64, ptr @arm_global, align 8
  ret i64 %value
}

define void @arm_vector(ptr %dst, ptr %a, ptr %b) {
  %av = load <4 x i32>, ptr %a, align 16
  %bv = load <4 x i32>, ptr %b, align 16
  %sum = add <4 x i32> %av, %bv
  store <4 x i32> %sum, ptr %dst, align 16
  ret void
}
