package main

// Model catalog — the advertised subset of the zcode-api catalog
// (src/provider/models.ts). glm-5.3 / glm-5.3-flash are the two models the
// proxy advertises; the client's model string is forwarded verbatim upstream.

import (
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func catalogModels() []pluginapi.ModelInfo {
	return []pluginapi.ModelInfo{
		{
			ID:                         "glm-5.4",
			Object:                     "model",
			OwnedBy:                    "zai",
			Type:                       "model",
			DisplayName:                "GLM-5.4 (Z.AI Coding Plan)",
			Description:                "Latest frontier GLM coding model on Z.AI (1M context, 128K output).",
			ContextLength:              1000000,
			MaxCompletionTokens:        128000,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "stream", "tools", "stop", "max_tokens", "reasoning"},
			SupportedInputModalities:   []string{"text", "image"},
			SupportedOutputModalities:  []string{"text"},
			Thinking: &pluginapi.ThinkingSupport{
				DynamicAllowed: true,
				ZeroAllowed:    true,
			},
		},
		{
			ID:                         "glm-5.3",
			Object:                     "model",
			OwnedBy:                    "zai",
			Type:                       "model",
			DisplayName:                "GLM-5.3 (Z.AI Coding Plan)",
			Description:                "Frontier GLM coding model on the Z.AI coding plan (1M context, 128K output).",
			ContextLength:              1000000,
			MaxCompletionTokens:        128000,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "stream", "tools", "stop", "max_tokens", "reasoning"},
			SupportedInputModalities:   []string{"text"},
			SupportedOutputModalities:  []string{"text"},
			Thinking: &pluginapi.ThinkingSupport{
				DynamicAllowed: true,
				ZeroAllowed:    true,
			},
		},
		{
			ID:                         "glm-5.3-flash",
			Object:                     "model",
			OwnedBy:                    "zai",
			Type:                       "model",
			DisplayName:                "GLM-5.3 Flash (Z.AI Coding Plan)",
			Description:                "Fast vision-capable GLM model; the start-plan gateway serves the -flash variant (claimed trial plans like the weekend package).",
			ContextLength:              1000000,
			MaxCompletionTokens:        128000,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "stream", "tools", "stop", "max_tokens", "reasoning"},
			SupportedInputModalities:   []string{"text", "image"},
			SupportedOutputModalities:  []string{"text"},
			Thinking: &pluginapi.ThinkingSupport{
				DynamicAllowed: true,
				ZeroAllowed:    true,
			},
		},
	}
}

// handleStaticModels: with ExecutorModelScope "oauth" the host does not use
// static models for public availability; provide the catalog anyway.
func handleStaticModels() pluginapi.ModelResponse {
	return pluginapi.ModelResponse{Provider: executorID, Models: catalogModels()}
}

// handleModelsForAuth: models available for one credential. The zcode-api
// proxy forwards any model string; we publish the advertised catalog.
func handleModelsForAuth(req pluginapi.AuthModelRequest) pluginapi.ModelResponse {
	provider := normalizeProviderID(req.AuthProvider)
	return pluginapi.ModelResponse{Provider: provider, Models: catalogModels()}
}

// modelRegistrationResponse backs the optional ModelRegistrar capability.
func modelRegistrationResponse() pluginapi.ModelRegistrationResponse {
	return pluginapi.ModelRegistrationResponse{
		Provider: executorID,
		Models:   catalogModels(),
	}
}
