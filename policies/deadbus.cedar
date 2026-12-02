// DeadBus Cedar Authorization Policies for Amazon Bedrock AgentCore Gateway
// Action identifiers follow AgentCore Gateway convention: <TargetName>___<ToolName>

// P1: Allow any authenticated operator to read feeder telemetry and LOTO status
permit(
    principal,
    action == AgentCore::Action::"LotoTools___get_feeder_status",
    resource
);

// P2: Allow authenticated technicians/supervisors to open an isolation permit
permit(
    principal,
    action == AgentCore::Action::"LotoTools___open_isolation_permit",
    resource
);

// P3: Allow personal lock application only when actor matches caller identity
permit(
    principal,
    action == AgentCore::Action::"LotoTools___apply_personal_lock",
    resource
)
when {
    context.input has actor_id &&
    context.input has caller_id &&
    context.input.actor_id == context.input.caller_id
};

// P4: Allow zero-energy verification recording only with bounded voltage reading
permit(
    principal,
    action == AgentCore::Action::"LotoTools___record_zero_energy_test",
    resource
)
when {
    context.input has measured_volts &&
    context.input.measured_volts >= 0 &&
    context.input.measured_volts <= 50000
};

// P5: Allow releasing a lock only for the caller's own personal lock
permit(
    principal,
    action == AgentCore::Action::"LotoTools___release_personal_lock",
    resource
)
when {
    context.input has lock_owner_id &&
    context.input has caller_id &&
    context.input.lock_owner_id == context.input.caller_id
};

// P6: Allow energization only when caller supplies a non-empty confirmation token
permit(
    principal,
    action == AgentCore::Action::"LotoTools___authorize_energization",
    resource
)
when {
    context.input has confirm_token &&
    context.input.confirm_token != ""
};

// F1: Hard deny any cross-operator lock removal
forbid(
    principal,
    action == AgentCore::Action::"LotoTools___release_personal_lock",
    resource
)
when {
    !(context.input has lock_owner_id) ||
    !(context.input has caller_id) ||
    context.input.lock_owner_id != context.input.caller_id
};

// F2: Hard deny wildcard or bulk equipment targets across all mutating actions
forbid(
    principal,
    action in [
        AgentCore::Action::"LotoTools___open_isolation_permit",
        AgentCore::Action::"LotoTools___apply_personal_lock",
        AgentCore::Action::"LotoTools___record_zero_energy_test",
        AgentCore::Action::"LotoTools___release_personal_lock",
        AgentCore::Action::"LotoTools___authorize_energization"
    ],
    resource
)
when {
    !(context.input has equipment_id) ||
    context.input.equipment_id like "*\**" ||
    context.input.equipment_id like "*all*" ||
    context.input.equipment_id like "*ALL*"
};

// F3: Hard deny energization on HV/MV switchgear prefixes (>1 kV) without Senior EE co-sign token
forbid(
    principal,
    action == AgentCore::Action::"LotoTools___authorize_energization",
    resource
)
when {
    (
        context.input.equipment_id like "FDR-*" ||
        context.input.equipment_id like "TX-*" ||
        context.input.equipment_id like "TIE-*"
    ) &&
    (!(context.input has senior_ee_token) || context.input.senior_ee_token == "")
};
