defmodule IxwayWorker.ApplicationTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  test "the worker starts under its supervisor without distribution" do
    refute Node.alive?()
    assert Node.get_cookie() == :nocookie
    assert is_pid(Process.whereis(IxwayWorker.Supervisor))
  end

  test "the dependency and the crypto module load without a device grant" do
    assert capture_io(&IxwayWorker.Application.check/0) ==
             "worker runtime ready, distribution disabled\n"
  end
end
