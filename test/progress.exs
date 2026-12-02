defmodule BoundedAuthorityReportAdapter.TestProgress do
  use GenServer

  @impl true
  def init(_options), do: {:ok, nil}

  @impl true
  def handle_cast({:test_started, test}, state) do
    IO.puts("Running #{inspect(test.module)}.#{test.name}")
    {:noreply, state}
  end

  def handle_cast(_event, state), do: {:noreply, state}
end
