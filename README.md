# Solving `crackme_NoVM` Challange Inside VMware

This repository is for educational reverse-engineering research. It documents analysis of an anti-VM crackme challenge and includes only the write-up, runtime tracer, and proof log. The original challenge archive and executable are intentionally not included.

## 1. Challenge Goal

The challenge asks for a technical write-up showing that the anti-VM sample can be executed inside a virtual machine.

The important point is that this is not a normal password crackme. The program is built to notice virtualized/debugged environments and then route execution into failure paths. A useful solution therefore needs two parts:

1. Show that the run happened inside a VM.
2. Show how the anti-VM/anti-debug state was repaired enough for the program to reach its success path.

## 2. Sample and Environment

Target archive:

```text
antivm.zip
SHA-256: ddde450cd41e7b56a6865cca887dae6e2bf00fd924d9096ec9cff487496eab0d
```

Extracted executable:

```text
EXE_PATH
SHA-256: 5e3abc2d38a41e0df846026c5e41690edff0498258d4594355cc633a062679b1
```

The proof run was produced in VMware:

```text
Manufacturer: VMware, Inc.
Model: VMware Virtual Platform
HypervisorPresent: True
BIOS: Phoenix Technologies LTD 6.00
```

## 3. Short Version

The sample decrypts and patches its own code at runtime. It also uses anti-debug checks and exception-driven control flow, so a normal debugger run does not give a clean path.

The working approach was runtime instrumentation:

1. Let the sample finish its own unpacking/patching stage.
2. Emulate the direct anti-debug syscall checks with clean answers.
3. Clear two final anti-debug poison writes.
4. Repair the callback-list state expected by the final dispatcher.
5. Return callback result `2`, which routes the final dispatcher to the success termination path.

The final proof is:

```text
probe rva=0x9ff4c
rip=...(+0x9ff4c) rax=0x2c rcx=0xffffffffffffffff rdx=0x10
exit code=16 signed=16
```

At that point the program is calling the native termination path with exit status `16`.

## 4. What Failed Before the Final Fix

Clean anti-debug emulation was necessary, but it was not enough by itself.

After the sample unpacked and the debugger checks were answered with clean values, the final state was still poisoned. The important encoded global was `DAT_140162b30`. Near the final dispatcher it decoded through this sequence:

```text
0x91b6b -> 1
0x91ba8 -> 16
0x91bb3 -> 16
0x91bfe -> 0
0x91c11 -> -1
```

That path exits with `10016`, which is failure.

So the problem was not just "hide the debugger." There was a missing runtime state object that the final dispatcher expected to exist.

## 5. The Missing Runtime State

The key missing object was an event callback list:

```text
callback list head:  DAT_140162bb0
callback guard:      DAT_140162c00
list walker:         0x14007ffb0
list insertion:      0x140085950
```

The walker calls each callback like this:

```c
callback(context, event, size);
```

After the callback returns, the program reads the event result from:

```text
event + 0x58
```

The value `2` is the important result. With result `2`, the event walker updates the encoded final state and the dispatcher no longer takes the poisoned failure branch.

## 6. Runtime Repair

At `0x91bb3`, just before the final call into the event walker, the natural callback list was empty. The tracer allocates a compatible one-entry list and installs a tiny callback stub:

```asm
48 c7 42 58 02 00 00 00    mov qword ptr [rdx+0x58], 2
c3                         ret
```

In plain English: when the program asks the callback for an event result, the stub writes `2` into the event structure and returns.

The tracer option that performs this repair is:

```text
alloc_event_result_list_at:91bb3:2
```

## 7. Reproduction Command

Run this from the repository root:

```powershell
$EXE_PATH = "C:\path\to\crackme_NoVM.exe"
python .\scripts\debug_trace.py $EXE_PATH no_defaults final_bypass emulate_clean_debug code_integrity_options:0x10 clear_set:9101f clear_set:91c11 compact_probe "probe_rva:91bb3,91bbc,9ff4c" "chain_bp:8eba0:91bb3,91bbc,9ff4c" "alloc_event_result_list_at:91bb3:2" "stdin_only:AAAAAAAAAAAAAAAA\n"
```

The input is not the important part here. The proof uses a 16-byte input because the goal is to repair the VM/runtime state and reach the success path, not to brute-force a password.

## 8. Proof Trace

The proof log is:

```text
proof/proof_event_result2_success_exit16_20260612.log
```

Critical lines:

```text
bp patch_footer_key_f6f4 addr=...
protect text target=...
hit hw_bp_8eba0 rva=0x8eba0
emulate_clean_debug NtQueryInformationProcess.ProcessDebugObjectHandle status=0xffffffffc0000353
emulate_clean_debug NtQuerySystemInformation.SystemKernelDebuggerInformation status=0x0
probe rva=0x91bb3
alloc_event_result_list_at hit=0x91bb3 base=0x1366ad30000 code=0x1366ad30080 value=0x2 old_head=0000000000000000 old_flag=00 stub=48c7425802000000c3
probe rva=0x91bbc
probe rva=0x9ff4c
rip=0x7ff7d569ff4c(+0x9ff4c) rax=0x2c rcx=0xffffffffffffffff rdx=0x10
exit code=16 signed=16
```

The final register state is the success signal:

```text
rax = 0x2c                         native syscall number used by the wrapper
rcx = 0xffffffffffffffff            current process pseudo-handle (-1)
rdx = 0x10                          exit status 16
```

The process then exits with code `16`.

## 9. Why This Counts as VM Execution

The run was performed in a VMware guest, and the proof was generated from that guest. The program reached the final `0x9ff4c` termination path and exited with `16`.

This is not a clean "double-click the EXE in a VM" run. It is an instrumented run. The instrumentation is the point of the solution: the sample deliberately corrupts or withholds state in VM/debugger conditions, and the tracer repairs that runtime state.

## 10. Scope of the Method

This proof does not rely on changing VMware host settings or modifying the executable on disk. The sample still runs inside a VM, but the tracer controls the process at runtime.

The important actions are:

1. Wait until the sample has unpacked and patched its own code.
2. Answer native anti-debug checks with clean values.
3. Prevent the late anti-debug poison state from controlling the final branch.
4. Rebuild the callback-list state that the final dispatcher expects.
5. Let the program continue into its own termination path with exit status `16`.
