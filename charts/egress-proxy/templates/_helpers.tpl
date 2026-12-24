{{- define "egress-proxy.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "egress-proxy.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "egress-proxy.namespace" -}}
{{- .Release.Namespace -}}
{{- end -}}

{{- define "egress-proxy.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "egress-proxy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "egress-proxy.selectorLabels" -}}
app.kubernetes.io/name: {{ include "egress-proxy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "egress-proxy.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "egress-proxy.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "egress-proxy.publicProxyName" -}}
{{- printf "%s-public" (include "egress-proxy.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "egress-proxy.effectiveDefaultProxyURL" -}}
{{- if .Values.injector.defaultProxyURL -}}
{{- .Values.injector.defaultProxyURL -}}
{{- else if .Values.publicProxy.enabled -}}
{{- printf "http://%s.%s.svc.cluster.local:%d" (include "egress-proxy.publicProxyName" .) (include "egress-proxy.namespace" .) (int .Values.publicProxy.service.port) -}}
{{- end -}}
{{- end -}}

{{- define "egress-proxy.effectiveExemptNamespaces" -}}
{{- $list := concat (default (list) .Values.injector.exemptNamespaces) (default (list) .Values.injector.extraExemptNamespaces) (list (include "egress-proxy.namespace" .)) | uniq -}}
{{- join "," $list -}}
{{- end -}}
