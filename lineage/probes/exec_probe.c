// Trace successful exec events. BCC supplies the tracepoint layout.
// The filename is a dynamic tracepoint field, not a kernel pointer.
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct event_t {
    u64 kernel_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    u8 filename_truncated;
    u8 parent_missing;
    char comm[16];
    char child_comm[16];
    char filename[256];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(sched, sched_process_exec) {
    struct event_t event = {};
    event.kernel_ns = bpf_ktime_get_ns();
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    bpf_get_current_comm(&event.child_comm, sizeof(event.child_comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent) {
        bpf_probe_read_kernel(&event.ppid, sizeof(event.ppid), &parent->tgid);
        int result = bpf_probe_read_kernel_str(&event.comm, sizeof(event.comm), parent->comm);
        event.parent_missing = result <= 0;
    } else {
        event.parent_missing = 1;
    }

    // BCC exposes __data_loc as a 32-bit packed length/offset.
    u32 loc = args->__data_loc_filename;
    u32 offset = loc & 0xffff;
    int length = bpf_probe_read_kernel_str(
        event.filename, sizeof(event.filename), (char *)args + offset);
    event.filename_truncated = length <= 0 || length >= sizeof(event.filename);
    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
