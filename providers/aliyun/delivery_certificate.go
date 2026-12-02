package aliyun

import (
	"fmt"
	"strconv"

	cn "github.com/gatework/cloudnet"
)

func numericNativeTarget(key string) func(cn.ResourceRef) (map[string]any, error) {
	return func(r cn.ResourceRef) (map[string]any, error) {
		id, err := strconv.ParseInt(r.ID, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("invalid %s resource identity", key)
		}
		return map[string]any{key: id}, nil
	}
}
func numericParent(key string) func(cn.Resource) map[string]any {
	return func(r cn.Resource) map[string]any {
		val, _ := strconv.ParseInt(r.Ref.ID, 10, 64)
		return map[string]any{key: val}
	}
}
func numberTarget(a Action) Action {
	if a.TargetParam != "" {
		a.TargetQuery = numericNativeTarget(a.TargetParam)
	}
	return a
}
func certificateSpecs() []Spec {
	makeSpec := func(kind, method, items, id, name, status, fields string) Spec {
		return Spec{Kind: kind, Product: "cas", List: method, Items: items, ID: id, Name: name, State: status, Page: "number", PageParam: "CurrentPage", SizeParam: "ShowSize", Fields: deliveryFields(fields)}
	}
	cert := makeSpec("certificate", "ListCertificates", "CertificateList", "CertificateId", "CertificateName", "CertificateStatus", "CertificateId CertificateName CertificateStatus CertificateSource CertIdentifier CommonName Domain SubjectAlternativeNames Issuer NotBefore NotAfter FingerPrint Serial Algorithm InstanceId")
	upload := deliveryAction("import", "UploadUserCertificate", "create", "", "CertId", "Name Cert Key ResourceGroupId")
	upload.TokenParam = "ClientToken"
	upload.Secrets = []string{"Cert", "Key"}
	remove := numberTarget(deliveryAction("delete", "DeleteUserCertificate", "delete", "CertId", "", ""))
	remove.TokenParam = "ClientToken"
	revoke := numberTarget(deliveryAction("revoke", "RevokeCertificate", "task", "CertificateId", "", "InstanceId"))
	cert.Actions = []Action{upload, remove, revoke, numberTarget(deliveryAction("share", "ShareCertificate", "task", "CertificateId", "", "TargetUserId"))}
	order := makeSpec("certificate-order", "ListUserCertificateOrder", "CertificateOrderList", "OrderId", "Name", "Status", "OrderId Domain CommonName Sans CertificateId InstanceId SourceType Issuer CertEndTime CertStartTime Fingerprint SerialNo TrusteeStatus ProductCode")
	order.Links = []Link{{Path: "CertificateId", Kind: cert.Kind, Relation: "issued"}}
	request := deliveryAction("request", "CreateCertificateForPackageRequest", "create", "", "OrderId", "Domain Csr ValidateType ProductCode CompanyName Username Email Phone")
	// Contact and material inputs are only resolved at dispatch time.
	request.Validate = validatePackageRequest
	request.Secrets = []string{"Csr", "Username", "CompanyName", "Email", "Phone"}
	renewOrder := numberTarget(deliveryAction("renew-package-order", "RenewCertificateOrderForPackageRequest", "task", "OrderId", "OrderId", ""))
	order.Actions = []Action{request, renewOrder, numberTarget(deliveryAction("cancel-request", "CancelCertificateForPackageRequest", "task", "OrderId", "", ""))}
	// The native detail can include PrivateKey and Certificate; neither leaves the SDK adapter.
	state := Spec{Kind: "certificate-validation", Product: "cas", ParentKind: order.Kind, ParentQuery: numericParent("OrderId"), List: "DescribeCertificateState", Items: ".", Page: "single", State: "Type", Fields: deliveryFields("Type Domain RecordDomain RecordType RecordValue Uri Content ValidateType CertId")}
	state.Project = func(r *cn.Resource, p *cn.Resource, _ map[string]any) []cn.Relation {
		if p != nil {
			r.Ref.ID = p.Ref.ID
		}
		return nil
	}
	csr := makeSpec("certificate-csr", "ListCsr", "CsrList", "CsrId", "Name", "", "Name CommonName Sans Algorithm KeySize HasPrivateKey")
	uc := deliveryAction("upload", "UploadCsr", "create", "", "CsrId", "Name Csr Key")
	uc.Secrets = []string{"Csr", "Key"}
	csr.Actions = []Action{uc, numberTarget(deliveryAction("delete", "DeleteCsr", "delete", "CsrId", "", ""))}
	instance := makeSpec("certificate-instance", "ListInstances", "InstanceList", "InstanceId", "Domain", "Status", "InstanceId InstanceType Domain CertificateId CertificateStatus Brand Spec AutoReissue InstanceEndTime CertificateNotAfter")
	details := Spec{Kind: "certificate-instance-detail", Product: "cas", List: "GetInstanceDetail", Items: ".", ID: "InstanceId", State: "Status", Name: "Domain", Page: "single", ParentKind: instance.Kind, ParentParam: "InstanceId", Fields: deliveryFields("InstanceId InstanceType Domain Status CertificateId CertIdentifier CertificateName CertificateStatus CertificateNotBefore CertificateNotAfter VersionType ValidationMethod GenerateCsrMethod KeyAlgorithm OrderEndTime InstanceEndTime"), Project: projectCertificateApplication}
	details.Links = []Link{{Path: "CertificateId", Kind: cert.Kind, Relation: "issued"}}
	prepare := deliveryAction("prepare-application", "UpdateInstance", "task", "InstanceId", "", "CertificateName Domain KeyAlgorithm ValidationMethod GenerateCsrMethod ContactIdList CompanyId Csr")
	prepare.Secrets = []string{"Csr"}
	prepare.Validate = validateCertificatePreparation
	instance.Actions = []Action{prepare, deliveryAction("apply-certificate", "ApplyCertificate", "task", "InstanceId", "", "")}
	instance.Links = []Link{{Path: "CertificateId", Kind: cert.Kind, Relation: "issued"}}
	job := makeSpec("certificate-deployment", "ListDeploymentJob", "Data", "Id", "Name", "Status", "Name Status JobType CertDomain CertType InstanceId ProductName Rollback ScheduleTime StartTime EndTime")
	job.Total = "Total"
	job.Actions = []Action{deliveryAction("create", "CreateDeploymentJob", "create", "", "JobId", "CertIds ContactIds JobType Name ResourceIds ScheduleTime"), numberTarget(deliveryAction("update", "UpdateDeploymentJob", "task", "JobId", "", "Name CertIds ResourceIds ContactIds ScheduleTime")), numberTarget(deliveryAction("set-status", "UpdateDeploymentJobStatus", "task", "JobId", "", "Status")), numberTarget(deliveryAction("rollback", "CreateRollbackTask", "task", "JobId", "", "WorkerId")), numberTarget(deliveryAction("delete", "DeleteDeploymentJob", "delete", "JobId", "", ""))}
	binding := Spec{Kind: "certificate-deployment-target", Product: "cas", ParentKind: job.Kind, ParentQuery: numericParent("JobId"), Page: "single", List: "ListDeploymentJobResource", Items: "Data", ID: "Id", Name: "Domain", State: "Status", Fields: deliveryFields("Domain CertId CloudProduct RegionId ListenerId ListenerPort InstanceId EnableHttps"), Project: dependentID, Links: []Link{{Path: "CertId", Kind: cert.Kind, Relation: "deploys"}}}
	workers := Spec{Kind: "certificate-deployment-worker", Product: "cas", ParentKind: job.Kind, ParentQuery: numericParent("JobId"), Page: "number", PageParam: "CurrentPage", SizeParam: "ShowSize", Total: "Total", List: "ListWorkerResource", Items: "Data", ID: "Id", Name: "ResourceDomain", State: "Status", Fields: deliveryFields("Id JobId CertId CertDomain CloudProduct RegionId ListenerId Port ResourceId ResourceDomain Status"), Project: dependentID, Links: []Link{{Path: "CertId", Kind: cert.Kind, Relation: "deploys"}}}
	return []Spec{cert, order, state, csr, instance, details, job, binding, workers}
}
