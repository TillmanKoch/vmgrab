package cmd

import (
	"fmt"
	"os"

	"github.com/enclaive/vmgrab/pkg/network"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var networkAnalyzeCmd = &cobra.Command{
	Use:   "network-analyze <pcap-file>",
	Short: "Analyze VM network PCAP flows and readable payloads",
	Long: `Analyze a PCAP file captured from a VM network interface.

The first version summarizes TCP/UDP flows, extracts basic HTTP and DNS data,
marks TLS as encrypted metadata, and optionally searches readable payloads.`,
	Args: cobra.ExactArgs(1),
	RunE: runNetworkAnalyze,
}

var (
	networkAnalyzeSearch     string
	networkAnalyzeMaxPayload int
)

func init() {
	rootCmd.AddCommand(networkAnalyzeCmd)
	networkAnalyzeCmd.Flags().StringVar(&networkAnalyzeSearch, "search", "", "Search string in readable payloads")
	networkAnalyzeCmd.Flags().IntVar(&networkAnalyzeMaxPayload, "max-payload", 4096, "Maximum payload bytes retained per flow")
}

func runNetworkAnalyze(cmd *cobra.Command, args []string) error {
	pcapPath := args[0]
	verbose, _ := cmd.Flags().GetBool("verbose")

	info, err := os.Stat(pcapPath)
	if err != nil {
		return fmt.Errorf("cannot access PCAP file: %w", err)
	}

	color.New(color.FgCyan, color.Bold).Printf("\n Network Analysis\n")
	fmt.Println(color.HiBlackString("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"))
	fmt.Printf("PCAP file:     %s\n", color.CyanString(pcapPath))
	fmt.Printf("File size:     %s\n", color.HiBlackString(network.FormatBytes(info.Size())))
	if networkAnalyzeSearch != "" {
		fmt.Printf("Search:        %s\n", color.YellowString(networkAnalyzeSearch))
	}
	fmt.Println()

	result, err := network.Analyze(network.AnalyzeOptions{
		FilePath:   pcapPath,
		Search:     networkAnalyzeSearch,
		MaxPayload: networkAnalyzeMaxPayload,
		Verbose:    verbose,
	})
	if err != nil {
		return err
	}

	fmt.Println(network.FormatAnalysis(result, networkAnalyzeSearch))
	return nil
}
