-- Script a loop: three pings on a direct link using the direct topology API.
topo.add_device("PC1", "end")
topo.add_device("PC2", "end")
topo.add_port("PC1", "aa:aa:aa:aa:aa:01", "10.0.0.1/24")
topo.add_port("PC2", "aa:aa:aa:aa:aa:02", "10.0.0.2/24")
topo.connect("PC1:0", "PC2:0")

for i = 1, 3 do
  exec("ping PC1 10.0.0.2")
  run(50)
end

log("lua example done")
