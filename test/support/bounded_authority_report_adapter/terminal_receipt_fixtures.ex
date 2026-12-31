defmodule BoundedAuthorityReportAdapter.TerminalReceiptFixtures do
  @moduledoc false
  alias AgentBlueprintProtocol.{Canonicalization, Digest, Federation}
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F

  def shell(result \\ "result") do
    digest = fn value -> {:string, Digest.to_tagged(Digest.of(value))} end

    {:object,
     [
       {"task_identity", {:string, "task.one"}},
       {"idempotency_identity", {:string, "idempotency.one"}},
       {"parent_execution_reference", {:string, "task.parent"}},
       {"initiating_subject", {:string, "initiator.one"}},
       {"blueprint_digest", digest.("blueprint")},
       {"deployment_digest", digest.("deployment")},
       {"input_commitment", digest.("input")},
       {"result_schema", digest.("schema")},
       {"result_classification_ceiling",
        {:object, [{"level", {:string, "public"}}, {"markers", {:array, []}}]}},
       {"time_policy", {:object, [{"elapsed_ms", {:integer, 1000}}]}},
       {"resource_policy",
        {:object, Enum.map(~w(attempts concurrency tokens cost), &{&1, {:integer, 1}})}},
       {"recovery_handle", {:string, "task.one"}},
       {"issuer", {:string, "issuer.one"}},
       {"subject", {:string, "holder.one"}},
       {"audience", {:string, "receiver.one"}},
       {"identity_mapping_evidence",
        {:object,
         [
           {"claims",
            {:array,
             [
               {:object,
                [{"kind", {:string, "binding"}}, {"value", {:string, "host-observed-identity"}}]}
             ]}}
         ]}},
       {"terminal_state", {:string, "completed"}},
       {"evidence_receipt",
        {:object,
         [
           {"result_digest", digest.(result)},
           {"checkpoint_history_commitment", digest.("history")},
           {"terminal_commitment", digest.("placeholder")}
         ]}},
       {"compatibility_reference",
        {:array,
         [
           {:object,
            [{"name", {:string, "transport"}}, {"identity", {:string, "example-transport"}}]}
         ]}},
       {"authority_proof_references", {:array, [digest.("authority")]}}
     ]}
  end

  def unsigned(result \\ "result") do
    shell = shell(result)
    commitment = F.ok!(Federation.terminal_commitment(%Federation{value: shell}))

    unsigned =
      receipt_member(shell, "terminal_commitment", {:string, Digest.to_tagged(commitment)})

    bytes = F.ok!(Canonicalization.encode(unsigned))
    input = %{content_digest: Digest.to_tagged(Digest.hash(:federation_envelope, bytes))}
    {unsigned, input, commitment}
  end

  def receipt_member({:object, members}, key, value) do
    {:object, receipt} = Map.fetch!(Map.new(members), "evidence_receipt")
    changed = {:object, List.keystore(receipt, key, 0, {key, value})}
    {:object, List.keyreplace(members, "evidence_receipt", 0, {"evidence_receipt", changed})}
  end
end
