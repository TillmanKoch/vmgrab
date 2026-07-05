package cmd

import (
	"fmt"
	"time"

	"github.com/enclaive/vmgrab/pkg/backend"
	"github.com/enclaive/vmgrab/pkg/network"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var networkDumpCmd = &cobra.Command{
	Use:   "network-dump <vm-name>",
	Short: "Capture VM TCP/UDP traffic into a PCAP file",
	Long: `Capture TCP/UDP traffic of a selected VM from the hypervisor side.

The command resolves the VM's host-side interface, such as vnetX, and invokes
tcpdump to write a PCAP file. Use only against VMs you own or are explicitly
authorized to test.`,
	Args: cobra.ExactArgs(1),
	RunE: runNetworkDump,
}

var (
	networkDumpOutput    string
	networkDumpDuration  time.Duration
	networkDumpFilter    string
	networkDumpInterface string
)

func init() {
	rootCmd.AddCommand(networkDumpCmd)
	networkDumpCmd.Flags().StringVarP(&networkDumpOutput, "output", "o", "/tmp", "Output directory for PCAP file")
	networkDumpCmd.Flags().DurationVar(&networkDumpDuration, "duration", 30*time.Second, "Capture duration")
	networkDumpCmd.Flags().StringVar(&networkDumpFilter, "filter", "tcp or udp", "BPF filter")
	networkDumpCmd.Flags().StringVar(&networkDumpInterface, "interface", "", "Host interface override, e.g. vnet0")
}

func runNetworkDump(cmd *cobra.Command, args []string) error {
	vmName := args[0]
	verbose, _ := cmd.Flags().GetBool("verbose")

	var vm *backend.VM
	if backendName != "" {
		b := GetBackend(verbose)
		if b == nil {
			return fmt.Errorf("backend not available: %s", backendName)
		}
		vms, err := b.List()
		if err != nil {
			return fmt.Errorf("failed to list targets: %w", err)
		}
		for i := range vms {
			if vms[i].Name == vmName {
				vm = &vms[i]
				break
			}
		}
	} else {
		_, vm = backend.FindVM(vmName, verbose)
	}
	if vm == nil {
		return fmt.Errorf("target not found: %s", vmName)
	}

	cyan := color.New(color.FgCyan, color.Bold)
	cyan.Printf("\n Network Dump: %s\n", vmName)
	fmt.Println(color.HiBlackString("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"))
	fmt.Printf("Target VM:     %s (PID %d)\n", color.CyanString(vmName), vm.PID)
	fmt.Printf("Output dir:    %s\n", color.HiBlackString(networkDumpOutput))
	fmt.Printf("Duration:      %s\n", color.HiBlackString(networkDumpDuration.String()))
	fmt.Printf("Filter:        %s\n", color.HiBlackString(networkDumpFilter))
	fmt.Println()

	result, err := network.Capture(network.CaptureOptions{
		VMName:    vmName,
		Interface: networkDumpInterface,
		OutputDir: networkDumpOutput,
		Filter:    networkDumpFilter,
		Duration:  networkDumpDuration,
		Verbose:   verbose,
	}, vm.PID)
	if err != nil {
		return err
	}

	color.Green("\nNetwork dump completed successfully!")
	fmt.Printf("Interface:     %s (%s)\n", color.HiBlackString(result.Interface.Name), result.Interface.Source)
	fmt.Printf("PCAP size:     %s\n", color.HiBlackString(network.FormatBytes(result.Bytes)))
	fmt.Printf("Location:      %s\n", color.HiBlackString(result.OutputPath))
	fmt.Println()
	color.Cyan("Next step:")
	fmt.Printf("Analyze PCAP: %s\n", color.HiWhiteString("vmgrab network-analyze %s", result.OutputPath))
	fmt.Println()
	return nil
}
