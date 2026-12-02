if System.get_env("BARA_TEST_PROGRESS") == "1" do
  Code.require_file("../../../test/progress.exs", __DIR__)
  ExUnit.start(formatters: [BoundedAuthorityReportAdapter.TestProgress, ExUnit.CLIFormatter])
else
  ExUnit.start()
end
