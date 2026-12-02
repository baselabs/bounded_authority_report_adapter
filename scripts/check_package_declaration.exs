config = Mix.Project.config()
app = config |> Keyword.fetch!(:app) |> Atom.to_string()

{tracked, 0} = System.cmd("git", ["ls-files", "-z"])
tracked = String.split(tracked, <<0>>, trim: true)

files =
  for entry <- config |> Keyword.fetch!(:package) |> Keyword.fetch!(:files),
      reduce: MapSet.new() do
    files ->
      matches =
        Enum.filter(tracked, fn path ->
          (path == entry or String.starts_with?(path, entry <> "/")) and
            match?({:ok, %File.Stat{type: :regular}}, File.lstat(path))
        end)

      if matches == [], do: Mix.raise("package.files has no tracked regular files for #{entry}")
      MapSet.union(files, MapSet.new(matches))
  end

requirements =
  config
  |> Keyword.fetch!(:deps)
  |> Enum.map(fn
    {name, requirement} -> {name, requirement, []}
    {name, requirement, opts} -> {name, requirement, opts}
  end)
  |> Enum.filter(fn {_name, _requirement, opts} ->
    is_nil(opts[:only]) or :prod in List.wrap(opts[:only])
  end)
  |> Map.new(fn {name, requirement, opts} ->
    name = Atom.to_string(name)
    package = to_string(Keyword.get(opts, :hex, name))

    {package,
     %{
       "app" => name,
       "optional" => Keyword.get(opts, :optional, false),
       "requirement" => requirement,
       "repository" => Keyword.get(opts, :repo, "hexpm")
     }}
  end)

expected = %{
  app => %{
    "app" => app,
    "directory" => ".",
    "files" => Enum.sort(files),
    "requirements" => requirements
  }
}

manifest = ".github/hex-packages.json" |> File.read!() |> :json.decode()

if manifest != expected do
  declared = get_in(manifest, [app, "files"]) |> List.wrap() |> MapSet.new()
  missing = Enum.sort(MapSet.difference(files, declared))
  extra = Enum.sort(MapSet.difference(declared, files))

  Mix.raise("""
  Hex package declaration differs from mix.exs or the tracked package files
  Missing from .github/hex-packages.json: #{inspect(missing)}
  Extra in .github/hex-packages.json: #{inspect(extra)}
  Expected requirements: #{inspect(requirements)}
  Check the package key, app, directory, requirements and sorted unique files.
  """)
end

IO.puts("Hex package declaration matches mix.exs and the tracked package files")
